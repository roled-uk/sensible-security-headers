<?php
/**
 * Remove plugin settings on uninstall.
 *
 * @package SensibleSecurityHeaders
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'sensible_security_headers_settings' );
