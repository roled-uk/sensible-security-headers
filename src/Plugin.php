<?php
/**
 * WordPress integration for security headers.
 *
 * @package SensibleSecurityHeaders
 */

namespace SensibleSecurityHeaders;

/**
 * Registers hooks, settings and the Site Health test.
 */
final class Plugin {

	/**
	 * Settings option name.
	 *
	 * @var string
	 */
	public const OPTION = 'sensible_security_headers_settings';

	/**
	 * Settings page slug.
	 *
	 * @var string
	 */
	public const PAGE = 'sensible-security-headers';

	/**
	 * Register the plugin's hooks.
	 *
	 * @return void
	 */
	public static function boot(): void {
		$plugin = new self();
		add_action( 'send_headers', array( $plugin, 'send_headers' ) );
		add_action( 'login_init', array( $plugin, 'send_headers' ) );
		add_action( 'admin_init', array( $plugin, 'register_settings' ) );
		add_action( 'admin_menu', array( $plugin, 'add_settings_page' ) );
		add_action( 'admin_enqueue_scripts', array( $plugin, 'enqueue_assets' ) );
		add_action( 'wp_ajax_sensible_security_headers_preview', array( $plugin, 'preview' ) );
		add_filter( 'site_status_tests', array( $plugin, 'site_health_tests' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( SENSIBLE_SECURITY_HEADERS_FILE ), array( $plugin, 'settings_link' ) );
	}

	/**
	 * Create an autoloaded option without replacing existing settings.
	 *
	 * @return void
	 */
	public static function activate(): void {
		add_option( self::OPTION, Headers::defaults(), '', true );
	}

	/**
	 * Read and validate saved settings.
	 *
	 * @return array
	 */
	private function settings(): array {
		return Headers::sanitise( get_option( self::OPTION, Headers::defaults() ) )['settings'];
	}

	/**
	 * Send headers unless output has started or another component set the header.
	 *
	 * @return void
	 */
	public function send_headers(): void {
		if ( headers_sent() ) {
			return;
		}

		/**
		 * Filter the final header array before existing headers are skipped.
		 *
		 * @param array $headers Header names mapped to values.
		 */
		$headers = apply_filters( 'sensible_security_headers', Headers::build( $this->settings(), is_ssl() ) );
		if ( headers_sent() ) {
			return;
		}

		$existing = array();
		foreach ( headers_list() as $line ) {
			$name              = strtolower( trim( explode( ':', $line, 2 )[0] ) );
			$existing[ $name ] = true;
		}
		foreach ( $headers as $name => $value ) {
			if ( ! isset( $existing[ strtolower( $name ) ] ) ) {
				header( $name . ': ' . $value, false );
			}
		}
	}

	/**
	 * Register settings with the WordPress Settings API.
	 *
	 * @return void
	 */
	public function register_settings(): void {
		register_setting(
			self::OPTION,
			self::OPTION,
			array(
				'type'              => 'array',
				'default'           => Headers::defaults(),
				'sanitize_callback' => array( $this, 'sanitise_settings' ),
			)
		);
		add_settings_section( 'sensible_security_headers_main', __( 'Header settings', 'sensible-security-headers' ), array( $this, 'section_description' ), self::PAGE );
		foreach ( $this->fields() as $key => $field ) {
			add_settings_field(
				'sensible_security_headers_' . $key,
				$field['label'],
				array( $this, 'render_field' ),
				self::PAGE,
				'sensible_security_headers_main',
				array(
					'label_for' => 'sensible_security_headers_' . $key,
					'key'       => $key,
					'field'     => $field,
				)
			);
		}
	}

	/**
	 * Translate pure validation errors and return only settings for persistence.
	 *
	 * @param mixed $input Submitted settings.
	 * @return array
	 */
	public function sanitise_settings( $input ): array {
		$result   = Headers::sanitise( $input );
		$messages = array(
			'settings'           => __( 'Settings must be an array. Default settings have been used.', 'sensible-security-headers' ),
			'toggle'             => __( 'Use an on or off value. The default has been used.', 'sensible-security-headers' ),
			'hsts_max_age'       => __( 'HSTS max-age must be a whole number of seconds of at least 0.', 'sensible-security-headers' ),
			'hsts_preload'       => __( 'HSTS preload requires includeSubDomains and a max-age of at least 31536000 seconds.', 'sensible-security-headers' ),
			'referrer_policy'    => __( 'Choose one of the eight supported Referrer-Policy values.', 'sensible-security-headers' ),
			'frame_options'      => __( 'X-Frame-Options must be SAMEORIGIN or DENY.', 'sensible-security-headers' ),
			'permissions_policy' => __( 'Permissions-Policy must contain comma-separated feature=(allowlist) items. Use self, src, *, or double-quoted HTTP or HTTPS origins in an allowlist.', 'sensible-security-headers' ),
			'coop'               => __( 'Choose same-origin or same-origin-allow-popups for Cross-Origin-Opener-Policy.', 'sensible-security-headers' ),
			'csp_mode'           => __( 'Choose off, report-only or enforce for Content-Security-Policy.', 'sensible-security-headers' ),
			'csp_policy'         => __( 'Enter a Content-Security-Policy without empty directives or repeated semicolons. An active policy cannot be empty.', 'sensible-security-headers' ),
		);
		foreach ( $result['errors'] as $key => $message ) {
			$translated = $messages[ $key ] ?? $messages['toggle'];
			if ( 'Use an on or off value. The default has been used.' === $message ) {
				$translated = $messages['toggle'];
			}
			add_settings_error( self::OPTION, 'sensible_security_headers_' . $key, $translated );
		}
		return $result['settings'];
	}

	/**
	 * Add the settings menu entry.
	 *
	 * @return void
	 */
	public function add_settings_page(): void {
		add_options_page( __( 'Security headers', 'sensible-security-headers' ), __( 'Security headers', 'sensible-security-headers' ), 'manage_options', self::PAGE, array( $this, 'render_page' ) );
	}

	/**
	 * Explain relevant opt-in settings.
	 *
	 * @return void
	 */
	public function section_description(): void {
		echo '<p>' . esc_html__( 'Existing response headers are preserved. HSTS is sent only over HTTPS. Permissions-Policy restricts camera, microphone and geolocation by default.', 'sensible-security-headers' ) . '</p>';
		echo '<p>' . esc_html__( 'Enable includeSubDomains only when every subdomain supports HTTPS. Preload also requires a max-age of at least 31536000 seconds; sending the directive does not submit your site to a preload list.', 'sensible-security-headers' ) . '</p>';
		echo '<p>' . esc_html__( 'Cross-Origin-Opener-Policy can disrupt sign-in pop-ups. Test Content-Security-Policy in report-only mode before enforcing it; enforcing a policy can block site resources.', 'sensible-security-headers' ) . '</p>';
	}

	/**
	 * Describe the settings controls.
	 *
	 * @return array
	 */
	private function fields(): array {
		return array(
			'hsts_enabled'               => array(
				'label' => __( 'Enable HSTS', 'sensible-security-headers' ),
				'type'  => 'checkbox',
			),
			'hsts_max_age'               => array(
				'label' => __( 'HSTS max-age (seconds)', 'sensible-security-headers' ),
				'type'  => 'number',
			),
			'hsts_include_subdomains'    => array(
				'label' => __( 'HSTS includeSubDomains', 'sensible-security-headers' ),
				'type'  => 'checkbox',
			),
			'hsts_preload'               => array(
				'label' => __( 'HSTS preload', 'sensible-security-headers' ),
				'type'  => 'checkbox',
			),
			'nosniff_enabled'            => array(
				'label' => __( 'Enable X-Content-Type-Options', 'sensible-security-headers' ),
				'type'  => 'checkbox',
			),
			'referrer_policy_enabled'    => array(
				'label' => __( 'Enable Referrer-Policy', 'sensible-security-headers' ),
				'type'  => 'checkbox',
			),
			'referrer_policy'            => array(
				'label'   => __( 'Referrer-Policy value', 'sensible-security-headers' ),
				'type'    => 'select',
				'choices' => array( 'no-referrer', 'no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'unsafe-url' ),
			),
			'frame_options_enabled'      => array(
				'label' => __( 'Enable X-Frame-Options', 'sensible-security-headers' ),
				'type'  => 'checkbox',
			),
			'frame_options'              => array(
				'label'   => __( 'X-Frame-Options value', 'sensible-security-headers' ),
				'type'    => 'select',
				'choices' => array( 'SAMEORIGIN', 'DENY' ),
			),
			'permissions_policy_enabled' => array(
				'label' => __( 'Enable Permissions-Policy', 'sensible-security-headers' ),
				'type'  => 'checkbox',
			),
			'permissions_policy'         => array(
				'label'       => __( 'Permissions-Policy value', 'sensible-security-headers' ),
				'type'        => 'textarea',
				'description' => __( 'Use comma-separated feature=(allowlist) items. An allowlist can be empty or contain self, src, *, and double-quoted HTTP or HTTPS origins separated by spaces.', 'sensible-security-headers' ),
			),
			'coop_enabled'               => array(
				'label' => __( 'Enable Cross-Origin-Opener-Policy', 'sensible-security-headers' ),
				'type'  => 'checkbox',
			),
			'coop'                       => array(
				'label'   => __( 'Cross-Origin-Opener-Policy value', 'sensible-security-headers' ),
				'type'    => 'select',
				'choices' => array( 'same-origin', 'same-origin-allow-popups' ),
			),
			'csp_mode'                   => array(
				'label'   => __( 'Content-Security-Policy mode', 'sensible-security-headers' ),
				'type'    => 'select',
				'choices' => array( 'off', 'report-only', 'enforce' ),
			),
			'csp_policy'                 => array(
				'label'       => __( 'Content-Security-Policy text', 'sensible-security-headers' ),
				'type'        => 'textarea',
				'description' => __( 'Separate directives with a single semicolon, with no leading or trailing semicolon. New lines and control characters are removed. Include report-uri or report-to with a reporting destination if you want violation reports.', 'sensible-security-headers' ),
			),
		);
	}

	/**
	 * Render one escaped Settings API control.
	 *
	 * @param array $args Field arguments.
	 * @return void
	 */
	public function render_field( array $args ): void {
		$key      = $args['key'];
		$field    = $args['field'];
		$settings = $this->settings();
		$value    = $settings[ $key ];
		$name     = self::OPTION . '[' . $key . ']';
		$id       = 'sensible_security_headers_' . $key;

		if ( 'checkbox' === $field['type'] ) {
			?>
			<input type="hidden" name="<?php echo esc_attr( $name ); ?>" value="0">
			<input type="checkbox" id="<?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( $name ); ?>" value="1" <?php checked( $value ); ?>>
			<?php
		} elseif ( 'select' === $field['type'] ) {
			$mode_labels = array(
				'off'         => __( 'Off', 'sensible-security-headers' ),
				'report-only' => __( 'Report-only', 'sensible-security-headers' ),
				'enforce'     => __( 'Enforce', 'sensible-security-headers' ),
			);
			?>
			<select id="<?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( $name ); ?>">
				<?php foreach ( $field['choices'] as $choice ) : ?>
					<option value="<?php echo esc_attr( $choice ); ?>" <?php selected( $value, $choice ); ?>><?php echo esc_html( 'csp_mode' === $key ? $mode_labels[ $choice ] : $choice ); ?></option>
				<?php endforeach; ?>
			</select>
			<?php
		} elseif ( 'textarea' === $field['type'] ) {
			?>
			<textarea class="large-text code" id="<?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( $name ); ?>" rows="4" aria-describedby="<?php echo esc_attr( $id . '_description' ); ?>"><?php echo esc_textarea( $value ); ?></textarea>
			<?php
		} else {
			?>
			<input type="number" id="<?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( $name ); ?>" value="<?php echo esc_attr( $value ); ?>" min="0" step="1">
			<?php
		}
		if ( isset( $field['description'] ) ) {
			echo '<p class="description" id="' . esc_attr( $id . '_description' ) . '">' . esc_html( $field['description'] ) . '</p>';
		}
	}

	/**
	 * Render the settings form and initial header preview.
	 *
	 * @return void
	 */
	public function render_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage these settings.', 'sensible-security-headers' ) );
		}
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'Security headers', 'sensible-security-headers' ); ?></h1>
			<?php settings_errors( self::OPTION ); ?>
			<form action="options.php" method="post" id="sensible-security-headers-form">
				<?php
				settings_fields( self::OPTION );
				do_settings_sections( self::PAGE );
				submit_button();
				?>
			</form>
			<h2><?php esc_html_e( 'Live header preview', 'sensible-security-headers' ); ?></h2>
			<p><?php esc_html_e( 'This preview uses the current form values and the HTTPS status of your site URL. Saving applies your changes. Existing headers and custom filters may affect the actual response.', 'sensible-security-headers' ); ?></p>
			<pre id="sensible-security-headers-preview" aria-live="polite"><?php echo esc_html( $this->preview_text( $this->settings() ) ); ?></pre>
		</div>
		<?php
	}

	/**
	 * Enqueue the live preview only on this settings page.
	 *
	 * @param string $hook Admin page hook.
	 * @return void
	 */
	public function enqueue_assets( string $hook ): void {
		if ( 'settings_page_' . self::PAGE !== $hook ) {
			return;
		}
		wp_enqueue_script( 'sensible-security-headers-settings', plugins_url( 'assets/settings.js', SENSIBLE_SECURITY_HEADERS_FILE ), array( 'jquery' ), SENSIBLE_SECURITY_HEADERS_VERSION, true );
		wp_localize_script(
			'sensible-security-headers-settings',
			'sensible_security_headers_preview',
			array(
				'url'   => admin_url( 'admin-ajax.php' ),
				'nonce' => wp_create_nonce( 'sensible_security_headers_preview' ),
				'error' => __( 'The preview could not be updated. Change a setting to try again.', 'sensible-security-headers' ),
			)
		);
	}

	/**
	 * Build a preview of unsaved values without persisting them.
	 *
	 * @return void
	 */
	public function preview(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
		check_ajax_referer( 'sensible_security_headers_preview', 'nonce' );
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Pure validator sanitises every field immediately below.
		$input  = isset( $_POST['settings'] ) ? wp_unslash( $_POST['settings'] ) : array();
		$result = Headers::sanitise( $input );
		wp_send_json_success( array( 'text' => $this->preview_text( $result['settings'] ) ) );
	}

	/**
	 * Format headers for display using the site's HTTPS status.
	 *
	 * @param array $settings Validated settings.
	 * @return string
	 */
	private function preview_text( array $settings ): string {
		$lines = array();
		foreach ( Headers::build( $settings, wp_is_using_https() ) as $name => $value ) {
			$lines[] = $name . ': ' . $value;
		}
		return $lines ? implode( "\n", $lines ) : __( 'No headers are enabled for this site.', 'sensible-security-headers' );
	}

	/**
	 * Register the direct Site Health check.
	 *
	 * @param array $tests Registered tests.
	 * @return array
	 */
	public function site_health_tests( array $tests ): array {
		$tests['direct']['sensible_security_headers_hsts'] = array(
			'label' => __( 'HTTPS security headers', 'sensible-security-headers' ),
			'test'  => array( $this, 'site_health_result' ),
		);
		return $tests;
	}

	/**
	 * Report whether HSTS is enabled on an HTTPS site.
	 *
	 * @return array
	 */
	public function site_health_result(): array {
		$settings = $this->settings();
		$good     = $settings['hsts_enabled'] && wp_is_using_https();
		return array(
			'label'       => $good ? __( 'HSTS is enabled on your HTTPS site', 'sensible-security-headers' ) : __( 'Enable HSTS on an HTTPS site', 'sensible-security-headers' ),
			'status'      => $good ? 'good' : 'recommended',
			'badge'       => array(
				'label' => __( 'Security', 'sensible-security-headers' ),
				'color' => 'blue',
			),
			'description' => '<p>' . esc_html__( 'HSTS asks browsers to use HTTPS for future visits. The plugin sends it only for HTTPS requests. Configure HTTPS before enabling HSTS.', 'sensible-security-headers' ) . '</p>',
			'actions'     => '<p><a href="' . esc_url( admin_url( 'options-general.php?page=' . self::PAGE ) ) . '">' . esc_html__( 'Review security header settings', 'sensible-security-headers' ) . '</a></p>',
			'test'        => 'sensible_security_headers_hsts',
		);
	}

	/**
	 * Add a shortcut on the plugins screen.
	 *
	 * @param array $links Existing action links.
	 * @return array
	 */
	public function settings_link( array $links ): array {
		if ( current_user_can( 'manage_options' ) ) {
			array_unshift( $links, '<a href="' . esc_url( admin_url( 'options-general.php?page=' . self::PAGE ) ) . '">' . esc_html__( 'Settings', 'sensible-security-headers' ) . '</a>' );
		}
		return $links;
	}
}
