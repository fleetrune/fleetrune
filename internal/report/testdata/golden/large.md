## WordPress maintenance report: large-portal (2026-12-15)

Scanned 2026-12-15 10:00 UTC with FleetRune 0.1.0. The scan reads files only; it does not log in to the site or run its code.

**Summary**

- **WordPress:** 6.7.1 (standard layout)
- **Plugins:** 300
- **Themes:** 12
- **Composer packages:** 45
- **Possible known vulnerabilities:** 13 in 13 components (3 critical, 3 high, 3 medium, 4 low)
- **Scan status:** complete

### Coverage

- Inventory: complete
- Versions: 352 of 358 known, unknown: plugin-000 (plugin), plugin-050 (plugin), plugin-100 (plugin), 3 more
- Vulnerability data: used — core/plugins/themes: used (wordfence, download 1 day old, feed 1 day old, current), Composer: not used.

### Possible known vulnerabilities

13 possible known vulnerabilities in 13 components: 3 critical, 3 high, 3 medium, 4 low.

To check by hand: 6 components without advisory details.

**Work list**

- Update plugin-092 (plugin) 2.2.2 → at least 9.9.9: 1 advisory, highest critical
- Update plugin-184 (plugin) 3.4.1 → at least 9.9.9: 1 advisory, highest critical
- Update plugin-276 (plugin) 4.6.0 → at least 9.9.9: 1 advisory, highest critical
- Update plugin-069 (plugin) 7.9.0 → at least 9.9.9: 1 advisory, highest high
- Update plugin-161 (plugin) 1.1.2 → at least 9.9.9: 1 advisory, highest high
- Update plugin-253 (plugin) 2.3.1 → at least 9.9.9: 1 advisory, highest high
- Update plugin-046 (plugin) 5.6.1 → at least 9.9.9: 1 advisory, highest medium
- Update plugin-138 (plugin) 6.8.0 → at least 9.9.9: 1 advisory, highest medium
- Update plugin-230 (plugin) 7.0.2 → at least 9.9.9: 1 advisory, highest medium
- Update plugin-023 (plugin) 3.3.2 → at least 9.9.9: 1 advisory, highest low
- Update plugin-115 (plugin) 4.5.1 → at least 9.9.9: 1 advisory, highest low
- Update plugin-207 (plugin) 5.7.0 → at least 9.9.9: 1 advisory, highest low
- Update plugin-299 (plugin) 6.9.2 → at least 9.9.9: 1 advisory, highest low
- Check by hand plugin-000 (plugin) (unconfirmed, severity unknown)
- Check by hand plugin-050 (plugin) (unconfirmed, severity unknown)
- Check by hand plugin-100 (plugin) (unconfirmed, severity unknown)
- Check by hand plugin-150 (plugin) (unconfirmed, severity unknown)
- Check by hand plugin-200 (plugin) (unconfirmed, severity unknown)
- Check by hand plugin-250 (plugin) (unconfirmed, severity unknown)

| Component | Installed | Critical | High | Medium | Low | No fix | Update to |
| --- | --- | --- | --- | --- | --- | --- | --- |
| plugin-092 (plugin) | 2.2.2 | 1 | 0 | 0 | 0 | 0 | at least 9.9.9 |
| plugin-184 (plugin) | 3.4.1 | 1 | 0 | 0 | 0 | 0 | at least 9.9.9 |
| plugin-276 (plugin) | 4.6.0 | 1 | 0 | 0 | 0 | 0 | at least 9.9.9 |
| plugin-069 (plugin) | 7.9.0 | 0 | 1 | 0 | 0 | 0 | at least 9.9.9 |
| plugin-161 (plugin) | 1.1.2 | 0 | 1 | 0 | 0 | 0 | at least 9.9.9 |
| plugin-253 (plugin) | 2.3.1 | 0 | 1 | 0 | 0 | 0 | at least 9.9.9 |
| plugin-046 (plugin) | 5.6.1 | 0 | 0 | 1 | 0 | 0 | at least 9.9.9 |
| plugin-138 (plugin) | 6.8.0 | 0 | 0 | 1 | 0 | 0 | at least 9.9.9 |
| plugin-230 (plugin) | 7.0.2 | 0 | 0 | 1 | 0 | 0 | at least 9.9.9 |
| plugin-023 (plugin) | 3.3.2 | 0 | 0 | 0 | 1 | 0 | at least 9.9.9 |
| plugin-115 (plugin) | 4.5.1 | 0 | 0 | 0 | 1 | 0 | at least 9.9.9 |
| plugin-207 (plugin) | 5.7.0 | 0 | 0 | 0 | 1 | 0 | at least 9.9.9 |
| plugin-299 (plugin) | 6.9.2 | 0 | 0 | 0 | 1 | 0 | at least 9.9.9 |

Next step: update each component to the version under "Update to", or later, and scan again. That clears every finding here that has a fix. Where it says "at least", a later version can be needed: the one named may still have a known vulnerability, one of the findings or another.

| Severity | Component | Installed | Fixed in | Advisory | Title |
| --- | --- | --- | --- | --- | --- |
| Critical | plugin-092 (plugin) | 2.2.2 | 9.9.9 | [adv-092](<https://example.test/advisories/adv-092>) | Synthetic advisory for plugin-092 |
| Critical | plugin-184 (plugin) | 3.4.1 | 9.9.9 | [adv-184](<https://example.test/advisories/adv-184>) | Synthetic advisory for plugin-184 |
| Critical | plugin-276 (plugin) | 4.6.0 | 9.9.9 | [adv-276](<https://example.test/advisories/adv-276>) | Synthetic advisory for plugin-276 |
| High | plugin-069 (plugin) | 7.9.0 | 9.9.9 | [adv-069](<https://example.test/advisories/adv-069>) | Synthetic advisory for plugin-069 |
| High | plugin-161 (plugin) | 1.1.2 | 9.9.9 | [adv-161](<https://example.test/advisories/adv-161>) | Synthetic advisory for plugin-161 |
| High | plugin-253 (plugin) | 2.3.1 | 9.9.9 | [adv-253](<https://example.test/advisories/adv-253>) | Synthetic advisory for plugin-253 |
| Medium | plugin-046 (plugin) | 5.6.1 | 9.9.9 | [adv-046](<https://example.test/advisories/adv-046>) | Synthetic advisory for plugin-046 |
| Medium | plugin-138 (plugin) | 6.8.0 | 9.9.9 | [adv-138](<https://example.test/advisories/adv-138>) | Synthetic advisory for plugin-138 |
| Medium | plugin-230 (plugin) | 7.0.2 | 9.9.9 | [adv-230](<https://example.test/advisories/adv-230>) | Synthetic advisory for plugin-230 |
| Low | plugin-023 (plugin) | 3.3.2 | 9.9.9 | [adv-023](<https://example.test/advisories/adv-023>) | Synthetic advisory for plugin-023 |
| Low | plugin-115 (plugin) | 4.5.1 | 9.9.9 | [adv-115](<https://example.test/advisories/adv-115>) | Synthetic advisory for plugin-115 |
| Low | plugin-207 (plugin) | 5.7.0 | 9.9.9 | [adv-207](<https://example.test/advisories/adv-207>) | Synthetic advisory for plugin-207 |
| Low | plugin-299 (plugin) | 6.9.2 | 9.9.9 | [adv-299](<https://example.test/advisories/adv-299>) | Synthetic advisory for plugin-299 |

**Could not be checked (6):** plugin-000 (plugin), plugin-050 (plugin), plugin-100 (plugin), plugin-150 (plugin), plugin-200 (plugin), plugin-250 (plugin). Their installed versions are unknown or could not be compared, so they were not found safe; check them by hand.

Advisory data: wordfence, 31,842 records, fetched 2026-12-14 09:30 UTC (1 day before this scan), feed updated 2026-12-14 06:00 UTC.

For data converted without --fetched-at, the fetch time is the modification time (file date).

### Plugins

| Plugin | Version | Requires | Notes |
| --- | --- | --- | --- |
| plugin-000 | unknown | PHP 8.1+ |  |
| plugin-001 | 2.1.1 |  |  |
| plugin-002 | 3.2.2 |  |  |
| plugin-003 | 4.3.0 |  |  |
| plugin-004 | 5.4.1 |  |  |
| plugin-005 | 6.5.2 |  |  |
| plugin-006 | 7.6.0 |  |  |
| plugin-007 | 1.7.1 |  |  |
| plugin-008 | 2.8.2 |  |  |
| plugin-009 | 3.9.0 |  |  |
| plugin-010 | 4.0.1 |  |  |
| plugin-011 | 5.1.2 |  |  |
| plugin-012 | 6.2.0 |  |  |
| plugin-013 | 7.3.1 |  |  |
| plugin-014 | 1.4.2 |  |  |
| plugin-015 | 2.5.0 |  |  |
| plugin-016 | 3.6.1 |  |  |
| plugin-017 | 4.7.2 |  |  |
| plugin-018 | 5.8.0 |  |  |
| plugin-019 | 6.9.1 |  |  |
| plugin-020 | 7.0.2 |  |  |
| plugin-021 | 1.1.0 |  |  |
| plugin-022 | 2.2.1 |  |  |
| plugin-023 | 3.3.2 |  | 1 advisory (low) |
| plugin-024 | 4.4.0 |  |  |
| plugin-025 | 5.5.1 |  |  |
| plugin-026 | 6.6.2 |  |  |
| plugin-027 | 7.7.0 |  |  |
| plugin-028 | 1.8.1 |  |  |
| plugin-029 | 2.9.2 |  |  |
| plugin-030 | 3.0.0 |  |  |
| plugin-031 | 4.1.1 |  |  |
| plugin-032 | 5.2.2 |  |  |
| plugin-033 | 6.3.0 |  |  |
| plugin-034 | 7.4.1 |  |  |
| plugin-035 | 1.5.2 |  |  |
| plugin-036 | 2.6.0 |  |  |
| plugin-037 | 3.7.1 |  |  |
| plugin-038 | 4.8.2 |  |  |
| plugin-039 | 5.9.0 |  |  |
| plugin-040 | 6.0.1 | PHP 8.1+ |  |
| plugin-041 | 7.1.2 |  |  |
| plugin-042 | 1.2.0 |  |  |
| plugin-043 | 2.3.1 |  |  |
| plugin-044 | 3.4.2 |  |  |
| plugin-045 | 4.5.0 |  |  |
| plugin-046 | 5.6.1 |  | 1 advisory (medium) |
| plugin-047 | 6.7.2 |  |  |
| plugin-048 | 7.8.0 |  |  |
| plugin-049 | 1.9.1 |  |  |
| plugin-050 | unknown |  |  |
| plugin-051 | 3.1.0 |  |  |
| plugin-052 | 4.2.1 |  |  |
| plugin-053 | 5.3.2 |  |  |
| plugin-054 | 6.4.0 |  |  |
| plugin-055 | 7.5.1 |  |  |
| plugin-056 | 1.6.2 |  |  |
| plugin-057 | 2.7.0 |  |  |
| plugin-058 | 3.8.1 |  |  |
| plugin-059 | 4.9.2 |  |  |
| plugin-060 | 5.0.0 |  |  |
| plugin-061 | 6.1.1 |  |  |
| plugin-062 | 7.2.2 |  |  |
| plugin-063 | 1.3.0 |  |  |
| plugin-064 | 2.4.1 |  |  |
| plugin-065 | 3.5.2 |  |  |
| plugin-066 | 4.6.0 |  |  |
| plugin-067 | 5.7.1 |  |  |
| plugin-068 | 6.8.2 |  |  |
| plugin-069 | 7.9.0 |  | 1 advisory (high) |
| plugin-070 | 1.0.1 |  |  |
| plugin-071 | 2.1.2 |  |  |
| plugin-072 | 3.2.0 |  |  |
| plugin-073 | 4.3.1 |  |  |
| plugin-074 | 5.4.2 |  |  |
| plugin-075 | 6.5.0 |  |  |
| plugin-076 | 7.6.1 |  |  |
| plugin-077 | 1.7.2 |  |  |
| plugin-078 | 2.8.0 |  |  |
| plugin-079 | 3.9.1 |  |  |
| plugin-080 | 4.0.2 | PHP 8.1+ |  |
| plugin-081 | 5.1.0 |  |  |
| plugin-082 | 6.2.1 |  |  |
| plugin-083 | 7.3.2 |  |  |
| plugin-084 | 1.4.0 |  |  |
| plugin-085 | 2.5.1 |  |  |
| plugin-086 | 3.6.2 |  |  |
| plugin-087 | 4.7.0 |  |  |
| plugin-088 | 5.8.1 |  |  |
| plugin-089 | 6.9.2 |  |  |
| plugin-090 | 7.0.0 |  |  |
| plugin-091 | 1.1.1 |  |  |
| plugin-092 | 2.2.2 |  | 1 advisory (critical) |
| plugin-093 | 3.3.0 |  |  |
| plugin-094 | 4.4.1 |  |  |
| plugin-095 | 5.5.2 |  |  |
| plugin-096 | 6.6.0 |  |  |
| plugin-097 | 7.7.1 |  |  |
| plugin-098 | 1.8.2 |  |  |
| plugin-099 | 2.9.0 |  |  |
| plugin-100 | unknown |  |  |
| plugin-101 | 4.1.2 |  |  |
| plugin-102 | 5.2.0 |  |  |
| plugin-103 | 6.3.1 |  |  |
| plugin-104 | 7.4.2 |  |  |
| plugin-105 | 1.5.0 |  |  |
| plugin-106 | 2.6.1 |  |  |
| plugin-107 | 3.7.2 |  |  |
| plugin-108 | 4.8.0 |  |  |
| plugin-109 | 5.9.1 |  |  |
| plugin-110 | 6.0.2 |  |  |
| plugin-111 | 7.1.0 |  |  |
| plugin-112 | 1.2.1 |  |  |
| plugin-113 | 2.3.2 |  |  |
| plugin-114 | 3.4.0 |  |  |
| plugin-115 | 4.5.1 |  | 1 advisory (low) |
| plugin-116 | 5.6.2 |  |  |
| plugin-117 | 6.7.0 |  |  |
| plugin-118 | 7.8.1 |  |  |
| plugin-119 | 1.9.2 |  |  |
| plugin-120 | 2.0.0 | PHP 8.1+ |  |
| plugin-121 | 3.1.1 |  |  |
| plugin-122 | 4.2.2 |  |  |
| plugin-123 | 5.3.0 |  |  |
| plugin-124 | 6.4.1 |  |  |
| plugin-125 | 7.5.2 |  |  |
| plugin-126 | 1.6.0 |  |  |
| plugin-127 | 2.7.1 |  |  |
| plugin-128 | 3.8.2 |  |  |
| plugin-129 | 4.9.0 |  |  |
| plugin-130 | 5.0.1 |  |  |
| plugin-131 | 6.1.2 |  |  |
| plugin-132 | 7.2.0 |  |  |
| plugin-133 | 1.3.1 |  |  |
| plugin-134 | 2.4.2 |  |  |
| plugin-135 | 3.5.0 |  |  |
| plugin-136 | 4.6.1 |  |  |
| plugin-137 | 5.7.2 |  |  |
| plugin-138 | 6.8.0 |  | 1 advisory (medium) |
| plugin-139 | 7.9.1 |  |  |
| plugin-140 | 1.0.2 |  |  |
| plugin-141 | 2.1.0 |  |  |
| plugin-142 | 3.2.1 |  |  |
| plugin-143 | 4.3.2 |  |  |
| plugin-144 | 5.4.0 |  |  |
| plugin-145 | 6.5.1 |  |  |
| plugin-146 | 7.6.2 |  |  |
| plugin-147 | 1.7.0 |  |  |
| plugin-148 | 2.8.1 |  |  |
| plugin-149 | 3.9.2 |  |  |
| plugin-150 | unknown |  |  |
| plugin-151 | 5.1.1 |  |  |
| plugin-152 | 6.2.2 |  |  |
| plugin-153 | 7.3.0 |  |  |
| plugin-154 | 1.4.1 |  |  |
| plugin-155 | 2.5.2 |  |  |
| plugin-156 | 3.6.0 |  |  |
| plugin-157 | 4.7.1 |  |  |
| plugin-158 | 5.8.2 |  |  |
| plugin-159 | 6.9.0 |  |  |
| plugin-160 | 7.0.1 | PHP 8.1+ |  |
| plugin-161 | 1.1.2 |  | 1 advisory (high) |
| plugin-162 | 2.2.0 |  |  |
| plugin-163 | 3.3.1 |  |  |
| plugin-164 | 4.4.2 |  |  |
| plugin-165 | 5.5.0 |  |  |
| plugin-166 | 6.6.1 |  |  |
| plugin-167 | 7.7.2 |  |  |
| plugin-168 | 1.8.0 |  |  |
| plugin-169 | 2.9.1 |  |  |
| plugin-170 | 3.0.2 |  |  |
| plugin-171 | 4.1.0 |  |  |
| plugin-172 | 5.2.1 |  |  |
| plugin-173 | 6.3.2 |  |  |
| plugin-174 | 7.4.0 |  |  |
| plugin-175 | 1.5.1 |  |  |
| plugin-176 | 2.6.2 |  |  |
| plugin-177 | 3.7.0 |  |  |
| plugin-178 | 4.8.1 |  |  |
| plugin-179 | 5.9.2 |  |  |
| plugin-180 | 6.0.0 |  |  |
| plugin-181 | 7.1.1 |  |  |
| plugin-182 | 1.2.2 |  |  |
| plugin-183 | 2.3.0 |  |  |
| plugin-184 | 3.4.1 |  | 1 advisory (critical) |
| plugin-185 | 4.5.2 |  |  |
| plugin-186 | 5.6.0 |  |  |
| plugin-187 | 6.7.1 |  |  |
| plugin-188 | 7.8.2 |  |  |
| plugin-189 | 1.9.0 |  |  |
| plugin-190 | 2.0.1 |  |  |
| plugin-191 | 3.1.2 |  |  |
| plugin-192 | 4.2.0 |  |  |
| plugin-193 | 5.3.1 |  |  |
| plugin-194 | 6.4.2 |  |  |
| plugin-195 | 7.5.0 |  |  |
| plugin-196 | 1.6.1 |  |  |
| plugin-197 | 2.7.2 |  |  |
| plugin-198 | 3.8.0 |  |  |
| plugin-199 | 4.9.1 |  |  |
| plugin-200 | unknown | PHP 8.1+ |  |
| plugin-201 | 6.1.0 |  |  |
| plugin-202 | 7.2.1 |  |  |
| plugin-203 | 1.3.2 |  |  |
| plugin-204 | 2.4.0 |  |  |
| plugin-205 | 3.5.1 |  |  |
| plugin-206 | 4.6.2 |  |  |
| plugin-207 | 5.7.0 |  | 1 advisory (low) |
| plugin-208 | 6.8.1 |  |  |
| plugin-209 | 7.9.2 |  |  |
| plugin-210 | 1.0.0 |  |  |
| plugin-211 | 2.1.1 |  |  |
| plugin-212 | 3.2.2 |  |  |
| plugin-213 | 4.3.0 |  |  |
| plugin-214 | 5.4.1 |  |  |
| plugin-215 | 6.5.2 |  |  |
| plugin-216 | 7.6.0 |  |  |
| plugin-217 | 1.7.1 |  |  |
| plugin-218 | 2.8.2 |  |  |
| plugin-219 | 3.9.0 |  |  |
| plugin-220 | 4.0.1 |  |  |
| plugin-221 | 5.1.2 |  |  |
| plugin-222 | 6.2.0 |  |  |
| plugin-223 | 7.3.1 |  |  |
| plugin-224 | 1.4.2 |  |  |
| plugin-225 | 2.5.0 |  |  |
| plugin-226 | 3.6.1 |  |  |
| plugin-227 | 4.7.2 |  |  |
| plugin-228 | 5.8.0 |  |  |
| plugin-229 | 6.9.1 |  |  |
| plugin-230 | 7.0.2 |  | 1 advisory (medium) |
| plugin-231 | 1.1.0 |  |  |
| plugin-232 | 2.2.1 |  |  |
| plugin-233 | 3.3.2 |  |  |
| plugin-234 | 4.4.0 |  |  |
| plugin-235 | 5.5.1 |  |  |
| plugin-236 | 6.6.2 |  |  |
| plugin-237 | 7.7.0 |  |  |
| plugin-238 | 1.8.1 |  |  |
| plugin-239 | 2.9.2 |  |  |
| plugin-240 | 3.0.0 | PHP 8.1+ |  |
| plugin-241 | 4.1.1 |  |  |
| plugin-242 | 5.2.2 |  |  |
| plugin-243 | 6.3.0 |  |  |
| plugin-244 | 7.4.1 |  |  |
| plugin-245 | 1.5.2 |  |  |
| plugin-246 | 2.6.0 |  |  |
| plugin-247 | 3.7.1 |  |  |
| plugin-248 | 4.8.2 |  |  |
| plugin-249 | 5.9.0 |  |  |
| plugin-250 | unknown |  |  |
| plugin-251 | 7.1.2 |  |  |
| plugin-252 | 1.2.0 |  |  |
| plugin-253 | 2.3.1 |  | 1 advisory (high) |
| plugin-254 | 3.4.2 |  |  |
| plugin-255 | 4.5.0 |  |  |
| plugin-256 | 5.6.1 |  |  |
| plugin-257 | 6.7.2 |  |  |
| plugin-258 | 7.8.0 |  |  |
| plugin-259 | 1.9.1 |  |  |
| plugin-260 | 2.0.2 |  |  |
| plugin-261 | 3.1.0 |  |  |
| plugin-262 | 4.2.1 |  |  |
| plugin-263 | 5.3.2 |  |  |
| plugin-264 | 6.4.0 |  |  |
| plugin-265 | 7.5.1 |  |  |
| plugin-266 | 1.6.2 |  |  |
| plugin-267 | 2.7.0 |  |  |
| plugin-268 | 3.8.1 |  |  |
| plugin-269 | 4.9.2 |  |  |
| plugin-270 | 5.0.0 |  |  |
| plugin-271 | 6.1.1 |  |  |
| plugin-272 | 7.2.2 |  |  |
| plugin-273 | 1.3.0 |  |  |
| plugin-274 | 2.4.1 |  |  |
| plugin-275 | 3.5.2 |  |  |
| plugin-276 | 4.6.0 |  | 1 advisory (critical) |
| plugin-277 | 5.7.1 |  |  |
| plugin-278 | 6.8.2 |  |  |
| plugin-279 | 7.9.0 |  |  |
| plugin-280 | 1.0.1 | PHP 8.1+ |  |
| plugin-281 | 2.1.2 |  |  |
| plugin-282 | 3.2.0 |  |  |
| plugin-283 | 4.3.1 |  |  |
| plugin-284 | 5.4.2 |  |  |
| plugin-285 | 6.5.0 |  |  |
| plugin-286 | 7.6.1 |  |  |
| plugin-287 | 1.7.2 |  |  |
| plugin-288 | 2.8.0 |  |  |
| plugin-289 | 3.9.1 |  |  |
| plugin-290 | 4.0.2 |  |  |
| plugin-291 | 5.1.0 |  |  |
| plugin-292 | 6.2.1 |  |  |
| plugin-293 | 7.3.2 |  |  |
| plugin-294 | 1.4.0 |  |  |
| plugin-295 | 2.5.1 |  |  |
| plugin-296 | 3.6.2 |  |  |
| plugin-297 | 4.7.0 |  |  |
| plugin-298 | 5.8.1 |  |  |
| plugin-299 | 6.9.2 |  | 1 advisory (low) |

### Themes

| Theme | Version |
| --- | --- |
| theme-00 | 1.0 |
| theme-01 | 1.1 |
| theme-02 | 1.2 |
| theme-03 | 1.3 |
| theme-04 | 1.4 |
| theme-05 | 1.5 |
| theme-06 | 1.6 |
| theme-07 | 1.7 |
| theme-08 | 1.8 |
| theme-09 | 1.9 |
| theme-10 | 1.10 |
| theme-11 | 1.11 |

### Composer packages

45 runtime, 0 development. Composer packages are listed but not checked for vulnerabilities.

### About this report

- Activation: whether each plugin or theme is active is not known. Inactive code can still be reachable.
- Versions come from each component's own file headers and are not verified.
- Renamed plugin folders: advisories are matched by folder name, so a plugin installed under another folder name is not matched.
- No finding is not proof of security: custom code, premium plugins and recently disclosed issues may be missing from the advisory data.

Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution).
