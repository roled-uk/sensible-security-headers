<?php
/**
 * Plugin Name: Sensible Security Headers
 * Description: Sensible HTTP security headers with a simple settings page.
 * Version: 1.0.0
 * Requires at least: 6.4
 * Requires PHP: 7.4
 * Author: Roled
 * License: GPL-2.0-or-later
 * Text Domain: sensible-security-headers
 *
 * @package SensibleSecurityHeaders
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'SENSIBLE_SECURITY_HEADERS_VERSION', '1.0.0' );
define( 'SENSIBLE_SECURITY_HEADERS_FILE', __FILE__ );

require_once __DIR__ . '/src/Headers.php';
require_once __DIR__ . '/src/Plugin.php';

SensibleSecurityHeaders\Plugin::boot();
register_activation_hook( __FILE__, array( SensibleSecurityHeaders\Plugin::class, 'activate' ) );
