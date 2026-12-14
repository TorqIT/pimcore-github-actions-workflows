<?php

declare(strict_types=1);

/*
 * Lists the Packagist security advisories that affect an SBOM's Composer packages but that GitHub has not reviewed into
 * its global advisory database (see action.yml).
 *
 * Usage: php check.php <sbom.cdx.json> <trivy-results.json|-> <ignore file|-> <output.json>
 */

require $_SERVER['COMPOSER_VENDOR_DIR'] . '/autoload.php';

use Composer\Semver\Semver;
use Symfony\Component\Yaml\Yaml;

const PACKAGIST_API = 'https://packagist.org/api/security-advisories/';
const PACKAGES_PER_REQUEST = 100;
const GITHUB_API = 'https://api.github.com';
const GITHUB_ADVISORY_LINK = '#^https://github\.com/([^/]+/[^/]+)/security/advisories/(GHSA(?:-[a-z0-9]{4}){3})#i';

[, $sbomPath, $trivyPath, $ignorePath, $outputPath] = $argv;

$installed = composerPackages(json_decode(file_get_contents($sbomPath), true, flags: JSON_THROW_ON_ERROR));
$reportedByTrivy = $trivyPath === '-' ? [] : trivyIds(json_decode(file_get_contents($trivyPath), true, flags: JSON_THROW_ON_ERROR));
$ignores = $ignorePath === '-' ? [] : ignoreEntries($ignorePath);

$findings = [];
foreach (array_chunk(array_keys($installed), PACKAGES_PER_REQUEST) as $names) {
    foreach (fetchAdvisories($names) as $name => $advisories) {
        foreach ($advisories as $advisory) {
            foreach ($installed[$name] as $version) {
                $finding = assess($advisory, $name, $version, $reportedByTrivy, $ignores);
                if ($finding !== null) {
                    $findings[] = withMaintainerSeverity($finding);
                }
            }
        }
    }
}

$unrated = array_filter($findings, fn (array $f): bool => $f['severity'] === 'UNKNOWN');
$findings = array_values(array_diff_key($findings, $unrated));
foreach ($unrated as $f) {
    printf("Skipped %s %s: %s has no severity\n", $f['package'], $f['installed'], $f['id']);
}

usort($findings, fn (array $a, array $b): int => [$a['package'], $a['id']] <=> [$b['package'], $b['id']]);
file_put_contents($outputPath, json_encode($findings, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));

foreach ($findings as $f) {
    printf("%s %s: %s %s%s\n", $f['package'], $f['installed'], $f['severity'], $f['id'], $f['fixed'] ? " (fixed in {$f['fixed']})" : '');
}
printf("%d advisory(ies) from Packagist that GitHub's advisory database doesn't have yet\n", count($findings));

/** @return array<string, list<string>> package name => installed versions */
function composerPackages(array $sbom): array
{
    $packages = [];
    foreach ($sbom['components'] ?? [] as $component) {
        if (!preg_match('#^pkg:composer/([^@]+)@(.+)$#', $component['purl'] ?? '', $m)) {
            continue;
        }
        $name = strtolower(rawurldecode($m[1]));
        $packages[$name][] = rawurldecode($m[2]);
    }

    return array_map(fn (array $versions): array => array_values(array_unique($versions)), $packages);
}

/** @return array<string, true> "package|advisory id" pairs Trivy already reported */
function trivyIds(array $results): array
{
    $ids = [];
    foreach ($results['Results'] ?? [] as $result) {
        foreach ($result['Vulnerabilities'] ?? [] as $vuln) {
            foreach ([$vuln['VulnerabilityID'], ...($vuln['VendorIDs'] ?? [])] as $id) {
                $ids[strtolower($vuln['PkgName']) . '|' . $id] = true;
            }
        }
    }

    return $ids;
}

/**
 * Reads the project's Trivy ignore file, so one file covers both scans.
 *
 * @return list<array{id: string, purls: list<string>}>
 */
function ignoreEntries(string $path): array
{
    if (!preg_match('/\.ya?ml$/', $path)) {
        $lines = array_map(fn (string $line): string => trim(explode('#', $line, 2)[0]), file($path));

        return array_map(fn (string $id): array => ['id' => $id, 'purls' => []], array_values(array_filter($lines)));
    }

    $today = gmdate('Y-m-d');
    $entries = [];
    foreach (Yaml::parse(withoutCommonIndent(file_get_contents($path)))['vulnerabilities'] ?? [] as $entry) {
        $expiry = $entry['expired_at'] ?? null;
        if ($expiry !== null && (is_int($expiry) ? gmdate('Y-m-d', $expiry) : (string) $expiry) < $today) {
            continue;
        }
        $entries[] = ['id' => (string) $entry['id'], 'purls' => $entry['purls'] ?? []];
    }

    return $entries;
}

/**
 * Trivy accepts a YAML document whose lines are all indented, but Symfony YAML rejects an indented first line,
 * so the indent every line shares is removed before parsing.
 */
function withoutCommonIndent(string $yaml): string
{
    $lines = preg_split('/\R/', $yaml);
    $indents = array_map(
        fn (string $line): int => strlen($line) - strlen(ltrim($line, ' ')),
        array_filter($lines, fn (string $line): bool => trim($line) !== ''),
    );
    $common = $indents === [] ? 0 : min($indents);

    return implode("\n", array_map(fn (string $line): string => substr($line, $common), $lines));
}

/** @return array<string, list<array>> */
function fetchAdvisories(array $names): array
{
    $options = [
        'method' => 'POST',
        'header' => "Content-Type: application/x-www-form-urlencoded\r\nUser-Agent: pimcore-github-actions-workflows",
        'content' => implode('&', array_map(fn (string $name): string => 'packages[]=' . rawurlencode($name), $names)),
        'timeout' => 30,
    ];
    for ($attempt = 1; ; $attempt++) {
        $response = @file_get_contents(PACKAGIST_API, context: httpContext($options));
        if ($response !== false) {
            return json_decode($response, true, flags: JSON_THROW_ON_ERROR)['advisories'] ?: [];
        }
        if ($attempt === 3) {
            throw new RuntimeException('Could not fetch advisories from Packagist');
        }
        sleep(5);
    }
}

function assess(array $advisory, string $name, string $version, array $reportedByTrivy, array $ignores): ?array
{
    // GitHub's global database has the advisory, so Trivy applies GitHub's reviewed version range to it
    if (in_array('GitHub', array_column($advisory['sources'], 'name'), true)) {
        return null;
    }

    $clause = matchingClause($advisory['affectedVersions'], $version);
    if ($clause === null) {
        return null;
    }

    $ids = array_values(array_unique(array_filter([
        $advisory['advisoryId'],
        $advisory['cve'],
        ...array_map(fn (array $s): ?string => preg_match('/GHSA(-[a-z0-9]{4}){3}/', $s['remoteId'], $m) ? $m[0] : null, $advisory['sources']),
    ])));

    foreach ($ids as $id) {
        if (isset($reportedByTrivy["$name|$id"])) {
            return null;
        }
    }
    foreach ($ignores as $ignore) {
        if (in_array($ignore['id'], $ids, true) && ignoreAppliesTo($ignore['purls'], $name, $version)) {
            return null;
        }
    }

    $link = $advisory['link'] ?: "https://packagist.org/security-advisories/{$advisory['advisoryId']}";

    return [
        'id' => $advisory['advisoryId'],
        'aliases' => array_values(array_diff($ids, [$advisory['advisoryId']])),
        'cve' => $advisory['cve'],
        'package' => $name,
        'installed' => $version,
        'severity' => strtoupper($advisory['severity'] ?? 'UNKNOWN'),
        'fixed' => preg_match('/(?<![<>=])<\s*([^\s,<>=|]+)/', $clause, $m) ? $m[1] : null,
        'title' => $advisory['title'],
        'link' => $link,
        'repository' => preg_match(GITHUB_ADVISORY_LINK, $link, $m) ? $m[1] : null,
    ];
}

/**
 * Packagist has no severity for the advisories it imported from FriendsOfPHP, but most of those are copies of an
 * advisory the maintainer published on their GitHub repository, which has the maintainer's severity.
 */
function withMaintainerSeverity(array $finding): array
{
    static $severities = [];

    if ($finding['severity'] !== 'UNKNOWN' || !preg_match(GITHUB_ADVISORY_LINK, $finding['link'], $m)) {
        return $finding;
    }
    [, $repository, $ghsa] = $m;

    $key = strtolower("$repository/$ghsa");
    if (!array_key_exists($key, $severities)) {
        $headers = "Accept: application/vnd.github+json\r\nUser-Agent: pimcore-github-actions-workflows";
        if ($token = getenv('GITHUB_TOKEN')) {
            $headers .= "\r\nAuthorization: Bearer $token";
        }
        $response = @file_get_contents(
            GITHUB_API . "/repos/$repository/security-advisories/$ghsa",
            context: httpContext(['method' => 'GET', 'header' => $headers, 'timeout' => 30]),
        );
        if ($response === false) {
            echo "::notice::Couldn't read the severity of $ghsa from $repository\n";
        }
        $severities[$key] = $response === false ? null : (json_decode($response, true)['severity'] ?? null);
    }
    if (in_array($severities[$key], ['critical', 'high', 'medium', 'low'], true)) {
        $finding['severity'] = strtoupper($severities[$key]);
    }

    return $finding;
}

/** @return resource */
function httpContext(array $options)
{
    $proxy = parse_url(getenv('HTTPS_PROXY') ?: getenv('https_proxy') ?: '');
    if (isset($proxy['host'], $proxy['port'])) {
        $options['proxy'] = "tcp://{$proxy['host']}:{$proxy['port']}";
        if (isset($proxy['user'])) {
            $credentials = rawurldecode($proxy['user']) . ':' . rawurldecode($proxy['pass'] ?? '');
            $options['header'] .= "\r\nProxy-Authorization: Basic " . base64_encode($credentials);
        }
    }

    return stream_context_create(['http' => $options]);
}

/** The part of an advisory's version constraint that the installed version falls in, if any */
function matchingClause(string $constraint, string $version): ?string
{
    foreach (preg_split('/\s*\|+\s*/', $constraint) as $clause) {
        try {
            if ($clause !== '' && Semver::satisfies($version, $clause)) {
                return $clause;
            }
        } catch (UnexpectedValueException) {
            echo "::notice::Skipped an unparsable version range on Packagist: $clause\n";
        }
    }

    return null;
}

function ignoreAppliesTo(array $purls, string $name, string $version): bool
{
    if ($purls === []) {
        return true;
    }
    foreach ($purls as $purl) {
        [$base, $pinned] = array_pad(explode('@', strtolower(rawurldecode($purl)), 2), 2, null);
        if ($base === "pkg:composer/$name" && ($pinned === null || $pinned === strtolower($version))) {
            return true;
        }
    }

    return false;
}
