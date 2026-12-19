## WordPress maintenance report: Bäckerei Müller GmbH (2026-12-15)

Scanned 2026-12-15 10:00 UTC with FleetRune 0.1.0. The scan reads files only; it does not log in to the site or run its code.

**Summary**

- **WordPress:** unknown version (standard layout)
- **Plugins:** 3, list may be incomplete
- **Themes:** not available
- **Possible known vulnerabilities:** none matched
- **Scan status:** partial (advisory data stale: 15 days)

> **Partial scan.** 3 checks are partial and 2 checks failed, so the results below may be missing items.
>
> - WordPress core (partial): One or more versions are missing or not in a recognised format.
> - Plugins (partial): More than one kind of problem occurred, such as skipped symlinks, special files or unsafe names, unreadable files, limits or unknown versions.
>   3 plugin folders or files were not inspected (1 symbolic link; 2 with names outside the safe character set, or folders in place of files). They are not listed below and were not checked for vulnerabilities. Rename or resolve them and rescan, or check them by hand.
> - Themes (failed): An expected file or directory was not found.
> - Composer (failed): The scan ran out of time before this check finished.
> - Vulnerability check (partial): More than one kind of problem occurred, such as skipped symlinks, special files or unsafe names, unreadable files, limits or unknown versions.

### Coverage

- Inventory: partial, core partial (unknown version), plugins partial (multiple), themes failed (not found), Composer failed (deadline exceeded)
- Versions: 2 of 4 known, unknown: WordPress core, hello-dolly (plugin, hello-dolly/hello-dolly.php)
- Vulnerability data: used (partial check) — core/plugins/themes: used (wordfence, download 15 days old, stale), Composer: not used.

### Possible known vulnerabilities

No known vulnerabilities matched. This is not proof the site is secure.

To check by hand: 2 components without advisory details.

**Work list**

- Check by hand WordPress core (unconfirmed, severity unknown)
- Check by hand hello-dolly (plugin) (unconfirmed, severity unknown)

**Could not be checked (2):** WordPress core, hello-dolly (plugin, hello-dolly/hello-dolly.php). Their installed versions are unknown or could not be compared, so they were not found safe; check them by hand.

Advisory data: wordfence, 31,842 records, fetched 2026-11-30 08:00 UTC (15 days before this scan).

For data converted without --fetched-at, the fetch time is the modification time (file date).

> **Warning:** The advisory data was older than the allowed age when this scan ran. Advisories published since it was fetched are missing. Refresh it with: fleetrune-advisories fetch --source=wordfence --out-dir="$HOME/fleetrune/data"

### Plugins

> **Not inspected:** 3 plugin folders or files were not inspected (1 symbolic link; 2 with names outside the safe character set, or folders in place of files). They are not listed below and were not checked for vulnerabilities. Rename or resolve them and rescan, or check them by hand.

| Plugin | Entry | Version |
| --- | --- | --- |
| akismet |  | 5.3 |
| hello-dolly | hello-dolly/hello-dolly.php | unknown |
| hello-dolly | hello-dolly/hello-extra.php | 0.9 |

### Themes

Not available. An expected file or directory was not found.

### Composer packages

Not available. The scan ran out of time before this check finished.

### About this report

- Activation: whether each plugin or theme is active is not known. Inactive code can still be reachable.
- Versions come from each component's own file headers and are not verified.
- Renamed plugin folders: advisories are matched by folder name, so a plugin installed under another folder name is not matched.
- No finding is not proof of security: custom code, premium plugins and recently disclosed issues may be missing from the advisory data.

Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution).
