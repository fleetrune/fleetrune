# Why a scan is partial or failed

A partial scan is a valid result with gaps. For a core checksum check the
brief shows `other`. Ask the developer to read the site report. A requested
comparison without a matching file or a changed `version.php` makes the scan
partial. Other differences and missing files alone do not.

For lists of components, `coverage.incomplete_checks` in the
brief has the check, the status, the reason codes and the sites. `partial`: the list
may miss items. `failed`: there is no list, so **nothing** of that kind was checked on
these sites. A warning of its own says so: `core_check_failed`, `plugins_check_failed`,
`themes_check_failed` or `composer_check_failed`. Tell it first and by its name. "Something may
be missing" is too little when not one plugin was looked at.

Explain the codes that are there, and say what the developer should look at. They
look themselves: the names of folders are only in the report of that site, which
you do not read.

| Code | What happened | What the developer can do |
| --- | --- | --- |
| `unreadable` | no permission to read a file or folder, or a read error | scan as a user that may read the files, such as the owner of the site; do not make the files readable for everybody |
| `symlink_skipped` | a symbolic link was not followed, on purpose | scan the real folder, or a copy with the links resolved |
| `not_found` | an expected file or folder is missing | check that the folder is the root of WordPress; for an unusual layout, `--core-dir` and `--content-dir` |
| `unsafe_entry` | a name that is not allowed, or a folder in place of a file | look at that folder by hand |
| `special_file` | a pipe, socket or device in place of a file | look at that folder by hand; it does not belong there |
| `limit_reached` | too many entries, or a file that is too large | look for a folder that does not belong there |
| `malformed` | a file is there, but cannot be read as what it should be | look at the file: damaged, or changed by hand |
| `release_mismatch` | `version.php` differs | check that file, the release and the locale before trusting the results |
| `version_mismatch` | the checksum file is for a different version | use the file for the installed version and locale |
| `locale_mismatch` | no checksum file matches the package locale | check the language of the installed package |
| `no_checksums_for_version` | the directory has no file for this version | add a file for the installed version |
| `slug_guess` | a repository scan guessed the slug from the folder name (the brief says `other`) | check the installed folder name and give it with `--slug` |
| `unknown_version` | a version is missing or unusual | look up the version by hand |
| `undetermined` | a version could not be compared with the vulnerability data | compare it by hand with the advisory |
| `deadline_exceeded` | the scan took longer than its time limit | scan again, or scan a local copy; slow network drives cause this |
| `stale_collection` | the saved list was too old at rematch | scan a fresh copy of the site |
| `optional_not_found` | no lockfile with `--include-composer=if-present` | no gap. If a lockfile is required, use `--include-composer` |
| `stale_dataset` | the vulnerability data was old | get new data with `fleetrune-advisories`, then scan again |
| `multiple` | several of these | see the other codes next to it |

With `--fail-on=incomplete`, a coverage gap gives exit 6 in `scan`,
`scan-all` and `fleet findings`. A finding or core difference that gives
exit 5 takes precedence. A missing optional lockfile alone is no gap.

Other gaps are in `coverage.warnings`, and each has a text. The usual remedies:

- `not_checked`: scan again with `--advisories=FILE`.
- `inventories_not_read`: the developer runs `fleetrune validate` on the folder.
- `sites_not_scanned_again`: the last scan of these sites failed. The output of that
  run says why. They are missing in the brief, so every number is too low.
- `composer_listed_not_checked`: scan again with the Composer data as well.
- `core_findings_missing`: the program that scanned was too old, and no check says so. It
  misses most vulnerabilities of WordPress itself on these sites, so never write that
  WordPress has none there. Install the current FleetRune and scan again.
- `old_scan`, `old_data`: scan again with new data.
- `scan_in_future`: the clock was wrong on the computer that scanned, or on this one. Correct it,
  and scan again.
- `acceptance_ends_soon`: no gap in a scan. The developer decides before that day whether to
  update or to accept again.

A site can also be missing without any warning, when its scan failed and left no file in
this folder. `fleetrune scan-all --missing` shows that: the developer
runs it, because it prints names.

Give the developer the command for the details. They run it in a terminal of their
own, after looking up which site it is:

```text
fleetrune fleet brief INVENTORY-FOLDER --names-for=brief.json
fleetrune report INVENTORY-FILE
```

Never propose to scan as root, to loosen permissions on a live site, or to switch a
check off. Say that everything the check would have listed is unknown for these
sites, also when their list of findings is short.
