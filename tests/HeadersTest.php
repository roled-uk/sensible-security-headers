<?php
/**
 * Unit tests for the dependency-free header builder.
 *
 * @package SensibleSecurityHeaders
 */

namespace SensibleSecurityHeaders\Tests;

use PHPUnit\Framework\TestCase;
use SensibleSecurityHeaders\Headers;

/**
 * Tests run through Composer without loading or stubbing WordPress.
 */
final class HeadersTest extends TestCase {

	/**
	 * Defaults retain the opt-in settings and the specified baseline headers.
	 *
	 * @return void
	 */
	public function testDefaults(): void {
		$defaults = array(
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
		$this->assertSame( $defaults, Headers::defaults() );
		$this->assertSame(
			array(
				'settings' => $defaults,
				'errors'   => array(),
			),
			Headers::sanitise( array() )
		);
		$this->assertSame(
			array(
				'X-Content-Type-Options' => 'nosniff',
				'Referrer-Policy'        => 'strict-origin-when-cross-origin',
				'X-Frame-Options'        => 'SAMEORIGIN',
				'Permissions-Policy'     => 'camera=(), microphone=(), geolocation=()',
			),
			Headers::build( array(), false )
		);
	}

	/**
	 * The same HSTS settings never send the header on HTTP.
	 *
	 * @return void
	 */
	public function testHstsOnlyOverHttps(): void {
		$this->assertArrayNotHasKey( 'Strict-Transport-Security', Headers::build( array(), false ) );
		$this->assertSame( 'max-age=31536000', Headers::build( array(), true )['Strict-Transport-Security'] );
	}

	/**
	 * Max-age accepts seconds including zero, and subdomains remain opt-in.
	 *
	 * @dataProvider hstsValues
	 * @param mixed  $age        Input max-age.
	 * @param bool   $subdomains Whether to include subdomains.
	 * @param string $expected   Expected HSTS value.
	 * @return void
	 */
	public function testHstsValues( $age, bool $subdomains, string $expected ): void {
		$input  = array(
			'hsts_max_age'            => $age,
			'hsts_include_subdomains' => $subdomains,
		);
		$result = Headers::sanitise( $input );
		$this->assertSame( array(), $result['errors'] );
		$this->assertSame( $expected, Headers::build( $input, true )['Strict-Transport-Security'] );
	}

	/**
	 * HSTS value examples.
	 *
	 * @return array
	 */
	public static function hstsValues(): array {
		return array(
			'zero'       => array( 0, false, 'max-age=0' ),
			'subdomains' => array( 3600, true, 'max-age=3600; includeSubDomains' ),
			'form input' => array( '7200', false, 'max-age=7200' ),
		);
	}

	/**
	 * Preload is accepted only with both required prerequisites.
	 *
	 * @dataProvider preloadValues
	 * @param int  $age        Max-age.
	 * @param bool $subdomains Subdomain setting.
	 * @param bool $allowed    Whether preload is allowed.
	 * @return void
	 */
	public function testPreloadRules( int $age, bool $subdomains, bool $allowed ): void {
		$input  = array(
			'hsts_preload'            => true,
			'hsts_max_age'            => $age,
			'hsts_include_subdomains' => $subdomains,
		);
		$result = Headers::sanitise( $input );
		$this->assertSame( $allowed, $result['settings']['hsts_preload'] );
		$this->assertSame( ! $allowed, isset( $result['errors']['hsts_preload'] ) );
		$this->assertSame( $allowed, is_int( strpos( Headers::build( $input, true )['Strict-Transport-Security'], '; preload' ) ) );
	}

	/**
	 * Preload prerequisites, including the exact boundary.
	 *
	 * @return array
	 */
	public static function preloadValues(): array {
		return array(
			'minimum'       => array( 31536000, true, true ),
			'larger'        => array( 63072000, true, true ),
			'short age'     => array( 31535999, true, false ),
			'no subdomains' => array( 31536000, false, false ),
			'neither'       => array( 0, false, false ),
		);
	}

	/**
	 * Every header toggle independently enables and disables its header.
	 *
	 * @dataProvider toggleValues
	 * @param string $setting Toggle setting key.
	 * @param string $header  Header controlled by it.
	 * @return void
	 */
	public function testEachToggle( string $setting, string $header ): void {
		$this->assertArrayHasKey( $header, Headers::build( array( $setting => true ), true ) );
		$this->assertArrayNotHasKey( $header, Headers::build( array( $setting => false ), true ) );
		$this->assertArrayHasKey( $header, Headers::build( array( $setting => '1' ), true ) );
		$this->assertArrayNotHasKey( $header, Headers::build( array( $setting => '0' ), true ) );
	}

	/**
	 * Header toggle mappings.
	 *
	 * @return array
	 */
	public static function toggleValues(): array {
		return array(
			array( 'hsts_enabled', 'Strict-Transport-Security' ),
			array( 'nosniff_enabled', 'X-Content-Type-Options' ),
			array( 'referrer_policy_enabled', 'Referrer-Policy' ),
			array( 'frame_options_enabled', 'X-Frame-Options' ),
			array( 'permissions_policy_enabled', 'Permissions-Policy' ),
			array( 'coop_enabled', 'Cross-Origin-Opener-Policy' ),
		);
	}

	/**
	 * All eight standard Referrer-Policy values are preserved.
	 *
	 * @dataProvider referrerValues
	 * @param string $policy Referrer policy.
	 * @return void
	 */
	public function testReferrerValues( string $policy ): void {
		$input = array( 'referrer_policy' => $policy );
		$this->assertSame( array(), Headers::sanitise( $input )['errors'] );
		$this->assertSame( $policy, Headers::build( $input, false )['Referrer-Policy'] );
	}

	/**
	 * Standard referrer values.
	 *
	 * @return array
	 */
	public static function referrerValues(): array {
		return array(
			array( 'no-referrer' ),
			array( 'no-referrer-when-downgrade' ),
			array( 'origin' ),
			array( 'origin-when-cross-origin' ),
			array( 'same-origin' ),
			array( 'strict-origin' ),
			array( 'strict-origin-when-cross-origin' ),
			array( 'unsafe-url' ),
		);
	}

	/**
	 * Both frame options are supported.
	 *
	 * @dataProvider frameValues
	 * @param string $value Frame option.
	 * @return void
	 */
	public function testFrameValues( string $value ): void {
		$input = array( 'frame_options' => $value );
		$this->assertSame( array(), Headers::sanitise( $input )['errors'] );
		$this->assertSame( $value, Headers::build( $input, false )['X-Frame-Options'] );
	}

	/**
	 * Frame options.
	 *
	 * @return array
	 */
	public static function frameValues(): array {
		return array( array( 'SAMEORIGIN' ), array( 'DENY' ) );
	}

	/**
	 * Permissions policies support empty allowlists and origin tokens.
	 *
	 * @dataProvider permissionsValues
	 * @param string $policy Valid policy.
	 * @return void
	 */
	public function testPermissionsValues( string $policy ): void {
		$input = array( 'permissions_policy' => $policy );
		$this->assertSame( array(), Headers::sanitise( $input )['errors'] );
		$this->assertSame( trim( $policy ), Headers::build( $input, false )['Permissions-Policy'] );
	}

	/**
	 * Valid Permissions-Policy examples.
	 *
	 * @return array
	 */
	public static function permissionsValues(): array {
		return array(
			array( 'camera=(), microphone=(), geolocation=()' ),
			array( 'camera=(self "https://example.com"), geolocation=(self)' ),
			array( ' camera = (src "https://example.org:8443"), microphone=(*) ' ),
		);
	}

	/**
	 * Malformed or empty Permissions-Policy falls back to its default.
	 *
	 * @dataProvider invalidPermissionsValues
	 * @param mixed $policy Invalid policy.
	 * @return void
	 */
	public function testInvalidPermissionsValues( $policy ): void {
		$result = Headers::sanitise( array( 'permissions_policy' => $policy ) );
		$this->assertSame( Headers::defaults()['permissions_policy'], $result['settings']['permissions_policy'] );
		$this->assertArrayHasKey( 'permissions_policy', $result['errors'] );
	}

	/**
	 * Invalid Permissions-Policy syntax and injection examples.
	 *
	 * @return array
	 */
	public static function invalidPermissionsValues(): array {
		return array(
			array( '' ),
			array( '   ' ),
			array( 'camera=self' ),
			array( 'camera=(self),, microphone=()' ),
			array( 'camera=(),' ),
			array( 'camera=(unknown)' ),
			array( 'camera=("javascript:alert")' ),
			array( 'camera=("https://example.com/path")' ),
			array( 'camera=("https://example.com?query=1")' ),
			array( "camera=()\r\nX-Test: injected" ),
			array( array() ),
		);
	}

	/**
	 * COOP remains opt-in for both supported values.
	 *
	 * @dataProvider coopValues
	 * @param string $value COOP value.
	 * @return void
	 */
	public function testCoopValues( string $value ): void {
		$input = array(
			'coop_enabled' => true,
			'coop'         => $value,
		);
		$this->assertSame( array(), Headers::sanitise( $input )['errors'] );
		$this->assertSame( $value, Headers::build( $input, false )['Cross-Origin-Opener-Policy'] );
		$input['coop_enabled'] = false;
		$this->assertArrayNotHasKey( 'Cross-Origin-Opener-Policy', Headers::build( $input, false ) );
	}

	/**
	 * Supported COOP values.
	 *
	 * @return array
	 */
	public static function coopValues(): array {
		return array( array( 'same-origin' ), array( 'same-origin-allow-popups' ) );
	}

	/**
	 * CSP's mode controls which header is emitted, with neither sent when off.
	 *
	 * @dataProvider cspModes
	 * @param string $mode     CSP mode.
	 * @param string $expected Expected header, or an empty string for off.
	 * @return void
	 */
	public function testCspModes( string $mode, string $expected ): void {
		$headers = Headers::build(
			array(
				'csp_mode'   => $mode,
				'csp_policy' => "default-src 'self'",
			),
			true
		);
		foreach ( array( 'Content-Security-Policy', 'Content-Security-Policy-Report-Only' ) as $name ) {
			if ( $expected === $name ) {
				$this->assertSame( "default-src 'self'", $headers[ $name ] );
			} else {
				$this->assertArrayNotHasKey( $name, $headers );
			}
		}
	}

	/**
	 * CSP modes and header names.
	 *
	 * @return array
	 */
	public static function cspModes(): array {
		return array(
			array( 'off', '' ),
			array( 'report-only', 'Content-Security-Policy-Report-Only' ),
			array( 'enforce', 'Content-Security-Policy' ),
		);
	}

	/**
	 * CSP strips line breaks and all ASCII control characters before use.
	 *
	 * @return void
	 */
	public function testCspSanitising(): void {
		$controls = '';
		for ( $code = 0; 32 > $code; ++$code ) {
			$controls .= chr( $code );
		}
		$input  = array(
			'csp_mode'   => 'report-only',
			'csp_policy' => "default-src 'self';\r\n script-src 'self'" . $controls . chr( 127 ),
		);
		$result = Headers::sanitise( $input );
		$this->assertSame( array(), $result['errors'] );
		$this->assertSame( "default-src 'self'; script-src 'self'", $result['settings']['csp_policy'] );
		$this->assertSame( $result['settings']['csp_policy'], Headers::build( $input, true )['Content-Security-Policy-Report-Only'] );
	}

	/**
	 * Empty directives are rejected, including leading and trailing separators.
	 *
	 * @dataProvider invalidCspValues
	 * @param mixed $policy Malformed policy.
	 * @return void
	 */
	public function testInvalidCspValues( $policy ): void {
		$input  = array(
			'csp_mode'   => 'enforce',
			'csp_policy' => $policy,
		);
		$result = Headers::sanitise( $input );
		$this->assertSame( '', $result['settings']['csp_policy'] );
		$this->assertSame( 'off', $result['settings']['csp_mode'] );
		$this->assertArrayHasKey( 'csp_policy', $result['errors'] );
		$this->assertArrayNotHasKey( 'Content-Security-Policy', Headers::build( $input, true ) );
	}

	/**
	 * Invalid active policies.
	 *
	 * @return array
	 */
	public static function invalidCspValues(): array {
		return array(
			array( '' ),
			array( ' ' ),
			array( "default-src 'self';; script-src 'self'" ),
			array( "default-src 'self'; ; script-src 'self'" ),
			array( ";default-src 'self'" ),
			array( "default-src 'self';" ),
			array( "default-src 'self'; :invalid" ),
			array( array() ),
		);
	}

	/**
	 * A valueless directive is valid, and an empty disabled policy is valid.
	 *
	 * @return void
	 */
	public function testValuelessAndDisabledCsp(): void {
		$input = array(
			'csp_mode'   => 'enforce',
			'csp_policy' => "default-src 'self'; upgrade-insecure-requests",
		);
		$this->assertSame( array(), Headers::sanitise( $input )['errors'] );
		$this->assertSame( $input['csp_policy'], Headers::build( $input, true )['Content-Security-Policy'] );
		$this->assertSame(
			array(),
			Headers::sanitise(
				array(
					'csp_mode'   => 'off',
					'csp_policy' => '',
				)
			)['errors']
		);
	}

	/**
	 * Invalid fields use their own defaults and report a useful error message.
	 *
	 * @dataProvider invalidFields
	 * @param string $key   Invalid field.
	 * @param mixed  $value Submitted value.
	 * @return void
	 */
	public function testInvalidFieldsFallBack( string $key, $value ): void {
		$result = Headers::sanitise( array( $key => $value ) );
		$this->assertSame( Headers::defaults()[ $key ], $result['settings'][ $key ] );
		$this->assertArrayHasKey( $key, $result['errors'] );
		$this->assertNotSame( '', $result['errors'][ $key ] );
	}

	/**
	 * Invalid scalar fields and malformed submitted types.
	 *
	 * @return array
	 */
	public static function invalidFields(): array {
		return array(
			array( 'hsts_max_age', -1 ),
			array( 'hsts_max_age', '-1' ),
			array( 'hsts_max_age', '1.5' ),
			array( 'hsts_max_age', true ),
			array( 'hsts_max_age', array() ),
			array( 'referrer_policy', 'unknown-policy' ),
			array( 'referrer_policy', array() ),
			array( 'frame_options', 'ALLOW-FROM' ),
			array( 'frame_options', 'sameorigin' ),
			array( 'coop', 'unsafe-none' ),
			array( 'csp_mode', 'enabled' ),
			array( 'nosniff_enabled', 'yes' ),
			array( 'hsts_preload', array() ),
			array( 'coop_enabled', null ),
		);
	}

	/**
	 * Non-array submissions return defaults with an error rather than throwing.
	 *
	 * @dataProvider nonArrayInputs
	 * @param mixed $input Malformed settings.
	 * @return void
	 */
	public function testNonArrayInput( $input ): void {
		$result = Headers::sanitise( $input );
		$this->assertSame( Headers::defaults(), $result['settings'] );
		$this->assertArrayHasKey( 'settings', $result['errors'] );
		$this->assertNotSame( '', $result['errors']['settings'] );
	}

	/**
	 * Non-array inputs from a malformed option or submission.
	 *
	 * @return array
	 */
	public static function nonArrayInputs(): array {
		return array( array( null ), array( false ), array( 123 ), array( 'invalid' ) );
	}

	/**
	 * An invalid field cannot discard valid fields or persist unknown keys.
	 *
	 * @return void
	 */
	public function testFallbackIsPerField(): void {
		$result = Headers::sanitise(
			array(
				'hsts_max_age'    => -1,
				'nosniff_enabled' => false,
				'frame_options'   => 'DENY',
				'unknown'         => 'discard me',
			)
		);
		$this->assertSame( 31536000, $result['settings']['hsts_max_age'] );
		$this->assertFalse( $result['settings']['nosniff_enabled'] );
		$this->assertSame( 'DENY', $result['settings']['frame_options'] );
		$this->assertArrayNotHasKey( 'unknown', $result['settings'] );
		$this->assertSame( array( 'hsts_max_age' ), array_keys( $result['errors'] ) );
		$this->assertSame(
			array(
				'settings' => $result['settings'],
				'errors'   => array(),
			),
			Headers::sanitise( $result['settings'] )
		);
	}
}
