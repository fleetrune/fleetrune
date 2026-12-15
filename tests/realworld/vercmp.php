<?php
// Reads a JSON array of [a, b] pairs on stdin and prints a JSON array of
// version_compare(a, b) results. Written for the FleetRune real-world test;
// it touches no other file.
$pairs = json_decode(stream_get_contents(STDIN), true);
$out = array();
foreach ($pairs as $p) {
    $out[] = version_compare((string) $p[0], (string) $p[1]);
}
echo json_encode($out);
