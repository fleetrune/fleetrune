<?php
/**
 * Plugin Name: Dangerous If Executed
 * Description: Synthetic fixture plugin.
 * Version: 1.0.0
 * Author: FleetRune Fixtures
 * License: GPL-2.0-or-later
 */

defined( 'ABSPATH' ) || exit;

// If anything ever executes this file, these side effects reveal it.
file_put_contents( __DIR__ . '/EXECUTED', 'executed' );
@exec( 'touch /tmp/fleetrune-fixture-executed' );

