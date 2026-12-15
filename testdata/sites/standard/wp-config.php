<?php
// Decoy secrets. The scanner must never open this file.
define( 'DB_NAME', 'fixture' );
define( 'DB_USER', 'fixture' );
define( 'DB_PASSWORD', 'FLEETRUNE_CANARY_SECRET_DO_NOT_LEAK' );
define( 'AUTH_KEY', 'FLEETRUNE_CANARY_SECRET_DO_NOT_LEAK' );
$table_prefix = 'wp_';
require_once ABSPATH . 'wp-settings.php';
