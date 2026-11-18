<?php
/**
 * Multisite: one set of settings for the whole network.
 *
 * Network-activated, the plugin reads its settings from the network, so every
 * site is protected the moment it exists — including sites created later. The
 * network administrator edits them under Network Admin → Settings → Login
 * Guard, and may give a single site its own settings (and take them back).
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Network Admin → Settings → Login Guard.
 *
 * @return void
 */
function lynbro_login_guard_network_menu() {
	if ( ! lynbro_login_guard_network_mode() ) {
		return;
	}
	add_submenu_page(
		'settings.php',
		__( 'Login Guard', 'lynbro-login-guard' ),
		__( 'Login Guard', 'lynbro-login-guard' ),
		'manage_network_options',
		'lynbro-login-guard-network',
		'lynbro_login_guard_render_settings'
	);
}
add_action( 'network_admin_menu', 'lynbro_login_guard_network_menu' );

/**
 * Save the network's settings (form posted to network/edit.php).
 *
 * The same sanitising as a single site, plus one network-only check: the
 * shared login address must not be taken by a page, post, category or tag on
 * any site that follows it, or it would be a 404 there.
 *
 * @return void
 */
function lynbro_login_guard_network_save() {
	if ( ! current_user_can( 'manage_network_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to change these settings.', 'lynbro-login-guard' ) );
	}
	check_admin_referer( 'lynbro_login_guard_network' );

	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitised field by field in lynbro_login_guard_sanitize_options().
	$input = isset( $_POST[ LYNBRO_LOGIN_GUARD_OPTION ] ) ? wp_unslash( (array) $_POST[ LYNBRO_LOGIN_GUARD_OPTION ] ) : array();
	$clean = lynbro_login_guard_sanitize_options( $input );

	if ( ! empty( $clean['hide_login'] ) ) {
		$collisions = lynbro_login_guard_network_slug_collisions( (string) $clean['login_slug'] );
		if ( $collisions ) {
			$current            = lynbro_login_guard_options();
			$clean['hide_login'] = (int) $current['hide_login'];
			$clean['login_slug'] = (string) $current['login_slug'];
			add_settings_error(
				LYNBRO_LOGIN_GUARD_OPTION,
				'lynbro_login_guard_network_slug',
				/* translators: %s: list of sites and what already uses the address there. */
				sprintf( __( 'That address is already taken on some sites, so the sign-in page would be a 404 there: %s', 'lynbro-login-guard' ), implode( ' · ', $collisions ) ),
				'error'
			);
		}
	}

	update_site_option( LYNBRO_LOGIN_GUARD_NETWORK_OPTION, $clean );
	lynbro_login_guard_flush_options_cache();

	if ( ! get_settings_errors( LYNBRO_LOGIN_GUARD_OPTION ) ) {
		add_settings_error( LYNBRO_LOGIN_GUARD_OPTION, 'settings_updated', __( 'Settings saved for every site that follows the network.', 'lynbro-login-guard' ), 'success' );
	}
	set_transient( 'settings_errors', get_settings_errors(), 30 );

	wp_safe_redirect( add_query_arg( array( 'page' => 'lynbro-login-guard-network', 'settings-updated' => 'true' ), network_admin_url( 'settings.php' ) ) );
	exit;
}
add_action( 'network_admin_edit_lynbro_login_guard_network', 'lynbro_login_guard_network_save' );

/**
 * Switch the current site between its own settings and the network's.
 *
 * @return void
 */
function lynbro_login_guard_site_own_toggle() {
	if ( ! lynbro_login_guard_network_mode() || ! lynbro_login_guard_can_override_site() ) {
		wp_die( esc_html__( 'You do not have permission to change these settings.', 'lynbro-login-guard' ) );
	}
	check_admin_referer( 'lynbro_login_guard_site_own' );
	$own = isset( $_POST['own'] ) && '1' === sanitize_key( wp_unslash( $_POST['own'] ) );
	lynbro_login_guard_set_site_own( $own );
	wp_safe_redirect( admin_url( 'admin.php?page=lynbro-login-guard-settings' ) );
	exit;
}
add_action( 'admin_post_lynbro_login_guard_site_own', 'lynbro_login_guard_site_own_toggle' );

/**
 * On a site's settings screen: whose settings are in force, and the switch.
 *
 * @return bool True when the site follows the network (the form is not shown).
 */
function lynbro_login_guard_print_network_notice() {
	if ( ! lynbro_login_guard_network_mode() || is_network_admin() ) {
		return false;
	}
	$follows = lynbro_login_guard_uses_network_settings();
	echo '<div class="notice notice-info inline lynbro-lg-network"><p>';
	if ( $follows ) {
		esc_html_e( 'This site follows the network\'s Login Guard settings. They protect every site of the network, including sites added later.', 'lynbro-login-guard' );
	} else {
		esc_html_e( 'This site has its own Login Guard settings instead of the network\'s.', 'lynbro-login-guard' );
	}
	echo '</p>';
	if ( current_user_can( 'manage_network_options' ) ) {
		printf(
			'<p><a href="%1$s">%2$s</a></p>',
			esc_url( network_admin_url( 'settings.php?page=lynbro-login-guard-network' ) ),
			esc_html__( 'Open the network settings', 'lynbro-login-guard' )
		);
	}
	if ( lynbro_login_guard_can_override_site() ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><p>';
		wp_nonce_field( 'lynbro_login_guard_site_own' );
		echo '<input type="hidden" name="action" value="lynbro_login_guard_site_own" />';
		echo '<input type="hidden" name="own" value="' . ( $follows ? '1' : '0' ) . '" />';
		submit_button(
			$follows ? __( 'Give this site its own settings', 'lynbro-login-guard' ) : __( 'Follow the network settings again', 'lynbro-login-guard' ),
			'secondary',
			'submit',
			false
		);
		echo '</p></form>';
	}
	echo '</div>';
	return $follows;
}
