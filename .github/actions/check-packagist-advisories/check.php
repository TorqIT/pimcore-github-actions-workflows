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
                    $findings[] = $finding;
                }
            }
        }
    }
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
    foreach (Yaml::parseFile($path)['vulnerabilities'] ?? [] as $entry) {
        $expiry = $entry['expired_at'] ?? null;
        if ($expiry !== null && (is_int($expiry) ? gmdate('Y-m-d', $expiry) : (string) $expiry) < $today) {
            continue;
        }
        $entries[] = ['id' => (string) $entry['id'], 'purls' => $entry['purls'] ?? []];
    }

    return $entries;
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
    $proxy = parse_url(getenv('HTTPS_PROXY') ?: getenv('https_proxy') ?: '');
    if (isset($proxy['host'], $proxy['port'])) {
        $options['proxy'] = "tcp://{$proxy['host']}:{$proxy['port']}";
        if (isset($proxy['user'])) {
            $credentials = rawurldecode($proxy['user']) . ':' . rawurldecode($proxy['pass'] ?? '');
            $options['header'] .= "\r\nProxy-Authorization: Basic " . base64_encode($credentials);
        }
    }
    for ($attempt = 1; ; $attempt++) {
        $response = @file_get_contents(PACKAGIST_API, context: stream_context_create(['http' => $options]));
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
    $sourceNames = array_column($advisory['sources'], 'name');
    // GitHub's global database has the advisory, so Trivy applies GitHub's reviewed version range to it
    if (in_array('GitHub', $sourceNames, true)) {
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

    return [
        'id' => $advisory['advisoryId'],
        'aliases' => array_values(array_diff($ids, [$advisory['advisoryId']])),
        'cve' => $advisory['cve'],
        'package' => $name,
        'installed' => $version,
        'severity' => strtoupper($advisory['severity'] ?? 'UNKNOWN'),
        'fixed' => preg_match('/(?<![<>=])<\s*([^\s,<>=|]+)/', $clause, $m) ? $m[1] : null,
        'title' => $advisory['title'],
        'link' => $advisory['link'] ?: "https://packagist.org/security-advisories/{$advisory['advisoryId']}",
        'source' => in_array('GitHubRepository', $sourceNames, true) ? 'maintainer' : 'FriendsOfPHP',
    ];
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
