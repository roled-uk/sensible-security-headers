<?php
/**
 * Pure header construction and settings validation.
 *
 * @package SensibleSecurityHeaders
 */

namespace SensibleSecurityHeaders;

/**
 * Contains no WordPress dependencies. Validation errors are translated by Plugin.
 */
final class Headers {

	/**
	 * Get the default settings.
	 *
	 * @return array
	 */
	public static function defaults(): array {
		return array(
			'hsts_enabled'               => true,
			'hsts_max_age'               => 31536000,
			'hsts_include_subdomains'    => false,
			'hsts_preload'               => false,
			'nosniff_enabled'            => true,
			'referrer_policy_enabled'    => true,
			'referrer_policy'            => 'strict-origin-when-cross-origin',
			'frame_options_enabled'      => true,
			'frame_options'              => 'SAMEORIGIN',
			'permissions_policy_enabled' => true,
			'permissions_policy'         => 'camera=(), microphone=(), geolocation=()',
			'coop_enabled'               => false,
			'coop'                       => 'same-origin',
			'csp_mode'                   => 'off',
			'csp_policy'                 => '',
		);
	}

	/**
	 * Build headers from validated settings, filling missing fields with defaults.
	 *
	 * @param array $settings Settings, including partial saved settings.
	 * @param bool  $is_https Whether this request uses HTTPS.
	 * @return array Header names mapped to values.
	 */
	public static function build( array $settings, bool $is_https ): array {
		$settings = self::sanitise( $settings )['settings'];
		$headers  = array();

		if ( $settings['hsts_enabled'] && $is_https ) {
			$hsts = 'max-age=' . $settings['hsts_max_age'];
			if ( $settings['hsts_include_subdomains'] ) {
				$hsts .= '; includeSubDomains';
			}
			if ( $settings['hsts_preload'] ) {
				$hsts .= '; preload';
			}
			$headers['Strict-Transport-Security'] = $hsts;
		}

		if ( $settings['nosniff_enabled'] ) {
			$headers['X-Content-Type-Options'] = 'nosniff';
		}
		if ( $settings['referrer_policy_enabled'] ) {
			$headers['Referrer-Policy'] = $settings['referrer_policy'];
		}
		if ( $settings['frame_options_enabled'] ) {
			$headers['X-Frame-Options'] = $settings['frame_options'];
		}
		if ( $settings['permissions_policy_enabled'] && '' !== $settings['permissions_policy'] ) {
			$headers['Permissions-Policy'] = $settings['permissions_policy'];
		}
		if ( $settings['coop_enabled'] ) {
			$headers['Cross-Origin-Opener-Policy'] = $settings['coop'];
		}
		if ( 'off' !== $settings['csp_mode'] && '' !== $settings['csp_policy'] ) {
			$name             = 'report-only' === $settings['csp_mode'] ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy';
			$headers[ $name ] = $settings['csp_policy'];
		}

		return $headers;
	}

	/**
	 * Validate fields independently, using defaults for missing or invalid fields.
	 *
	 * Mixed input is intentional: malformed option submissions must also be safe.
	 * Errors are keyed by field; they are metadata and must not be saved as settings.
	 *
	 * @param mixed $input Submitted settings.
	 * @return array Array containing settings and error messages.
	 */
	public static function sanitise( $input ): array {
		$settings = self::defaults();
		$errors   = array();
		$messages = self::error_messages();

		if ( ! is_array( $input ) ) {
			return array(
				'settings' => $settings,
				'errors'   => array( 'settings' => $messages['settings'] ),
			);
		}

		foreach ( $settings as $key => $default ) {
			if ( ! array_key_exists( $key, $input ) ) {
				continue;
			}
			$value = $input[ $key ];
			if ( is_bool( $default ) ) {
				if ( in_array( $value, array( true, false, 1, 0, '1', '0' ), true ) ) {
					$settings[ $key ] = (bool) $value;
				} else {
					$errors[ $key ] = $messages['toggle'];
				}
			}
		}

		if ( array_key_exists( 'hsts_max_age', $input ) ) {
			$value = $input['hsts_max_age'];
			if ( ( is_int( $value ) || is_string( $value ) ) && false !== filter_var( $value, FILTER_VALIDATE_INT, array( 'options' => array( 'min_range' => 0 ) ) ) ) {
				$settings['hsts_max_age'] = (int) $value;
			} else {
				$errors['hsts_max_age'] = $messages['hsts_max_age'];
			}
		}

		$choices = array(
			'referrer_policy' => array( 'no-referrer', 'no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'unsafe-url' ),
			'frame_options'   => array( 'SAMEORIGIN', 'DENY' ),
			'coop'            => array( 'same-origin', 'same-origin-allow-popups' ),
			'csp_mode'        => array( 'off', 'report-only', 'enforce' ),
		);
		foreach ( $choices as $key => $allowed ) {
			if ( array_key_exists( $key, $input ) ) {
				if ( in_array( $input[ $key ], $allowed, true ) ) {
					$settings[ $key ] = $input[ $key ];
				} else {
					$errors[ $key ] = $messages[ $key ];
				}
			}
		}

		if ( array_key_exists( 'permissions_policy', $input ) ) {
			$value = $input['permissions_policy'];
			if ( is_string( $value ) && self::valid_permissions_policy( $value ) ) {
				$settings['permissions_policy'] = trim( $value );
			} else {
				$errors['permissions_policy'] = $messages['permissions_policy'];
			}
		}

		if ( array_key_exists( 'csp_policy', $input ) ) {
			$value = $input['csp_policy'];
			if ( is_string( $value ) ) {
				$value = trim( preg_replace( '/[\x00-\x1F\x7F]/', '', $value ) );
			}
			if ( is_string( $value ) && self::valid_csp( $value ) ) {
				$settings['csp_policy'] = $value;
			} else {
				$errors['csp_policy'] = $messages['csp_policy'];
			}
		}
		if ( 'off' !== $settings['csp_mode'] && '' === $settings['csp_policy'] ) {
			$settings['csp_mode'] = 'off';
			$errors['csp_policy'] = $messages['csp_policy'];
		}
		if ( $settings['hsts_preload'] && ( ! $settings['hsts_include_subdomains'] || 31536000 > $settings['hsts_max_age'] ) ) {
			$settings['hsts_preload'] = false;
			$errors['hsts_preload']   = $messages['hsts_preload'];
		}

		return array(
			'settings' => $settings,
			'errors'   => $errors,
		);
	}

	/**
	 * Get dependency-free error messages, keyed for translation at the WP boundary.
	 *
	 * @return array
	 */
	private static function error_messages(): array {
		return array(
			'settings'           => 'Settings must be an array. Default settings have been used.',
			'toggle'             => 'Use an on or off value. The default has been used.',
			'hsts_max_age'       => 'HSTS max-age must be a whole number of seconds of at least 0.',
			'hsts_preload'       => 'HSTS preload requires includeSubDomains and a max-age of at least 31536000 seconds.',
			'referrer_policy'    => 'Choose one of the eight supported Referrer-Policy values.',
			'frame_options'      => 'X-Frame-Options must be SAMEORIGIN or DENY.',
			'permissions_policy' => 'Permissions-Policy must contain comma-separated feature=(allowlist) items. Use self, src, *, or double-quoted HTTP or HTTPS origins in an allowlist.',
			'coop'               => 'Choose same-origin or same-origin-allow-popups for Cross-Origin-Opener-Policy.',
			'csp_mode'           => 'Choose off, report-only or enforce for Content-Security-Policy.',
			'csp_policy'         => 'Enter a Content-Security-Policy without empty directives or repeated semicolons. An active policy cannot be empty.',
		);
	}

	/**
	 * Check the feature=(allowlist) syntax, rejecting header injection and empties.
	 *
	 * @param string $policy Policy to validate.
	 * @return bool
	 */
	private static function valid_permissions_policy( string $policy ): bool {
		if ( '' === trim( $policy ) || preg_match( '/[\x00-\x1F\x7F]/', $policy ) ) {
			return false;
		}
		foreach ( explode( ',', $policy ) as $item ) {
			if ( ! preg_match( '/\A\s*[a-z][a-z0-9-]*\s*=\s*\(([^()]*)\)\s*\z/', $item, $matches ) ) {
				return false;
			}
			$allowlist = trim( $matches[1] );
			if ( '' === $allowlist ) {
				continue;
			}
			if ( ! preg_match( '/\A(?:self|src|\*|"https?:\/\/[^"\s(),;]+")(?:(?: +)(?:self|src|\*|"https?:\/\/[^"\s(),;]+"))*\z/', $allowlist ) ) {
				return false;
			}
			preg_match_all( '/"([^"]+)"/', $allowlist, $origins );
			foreach ( $origins[1] as $origin ) {
				$parts = parse_url( $origin ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Pure class must not call WordPress.
				if ( false === $parts || empty( $parts['host'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['path'] ) || isset( $parts['query'] ) || isset( $parts['fragment'] ) ) {
					return false;
				}
			}
		}
		return true;
	}

	/**
	 * Check directive structure, leaving source expression semantics to the browser.
	 *
	 * @param string $policy Policy with control characters removed.
	 * @return bool
	 */
	private static function valid_csp( string $policy ): bool {
		if ( '' === $policy ) {
			return true;
		}
		foreach ( explode( ';', $policy ) as $directive ) {
			if ( ! preg_match( '/\A[a-z][a-z0-9-]*(?: +[^;]+)?\z/i', trim( $directive ) ) ) {
				return false;
			}
		}
		return true;
	}
}
