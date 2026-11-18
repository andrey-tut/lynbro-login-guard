<?php
/**
 * Moving over from WPS Hide Login.
 *
 * WPS Hide Login is the plugin most people already have when they find this
 * one. Its address lives in two options — whl_page (the sign-in slug) and
 * whl_redirect_admin (where a stranger at /wp-admin/ is sent, "404" by
 * default). Copying them means the address the owner has bookmarked keeps
 * working, and the change of plugin is invisible to everybody who signs in.
 *
 * Nothing of theirs is changed or deleted: the owner deactivates it when ready.
 * While both run they take turns answering the same page, so we say so.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * The plugin file WPS Hide Login is activated by.
 */
define( 'LYNBRO_LOGIN_GUARD_WPS_FILE', 'wps-hide-login/wps-hide-login.php' );

/**
 * Is WPS Hide Login switched on, on this site or the whole network?
 *
 * @return bool
 */
function lynbro_login_guard_wps_active() {
	if ( in_array( LYNBRO_LOGIN_GUARD_WPS_FILE, (array) get_option( 'active_plugins', array() ), true ) ) {
		return true;
	}
	if ( function_exists( 'is_multisite' ) && is_multisite() ) {
		$network = (array) get_site_option( 'active_sitewide_plugins', array() );
		return isset( $network[ LYNBRO_LOGIN_GUARD_WPS_FILE ] );
	}
	return false;
}

/**
 * What WPS Hide Login has stored, or an empty slug when it never ran here.
 *
 * @return array{slug:string,redirect:string}
 */
function lynbro_login_guard_wps_settings() {
	$slug     = (string) get_option( 'whl_page', '' );
	$redirect = (string) get_option( 'whl_redirect_admin', '' );
	if ( function_exists( 'is_multisite' ) && is_multisite() && '' === $slug ) {
		$slug     = (string) get_site_option( 'whl_page', '' );
		$redirect = '' === $redirect ? (string) get_site_option( 'whl_redirect_admin', '' ) : $redirect;
	}
	return array(
		'slug'     => lynbro_login_guard_sanitize_slug( $slug ),
		'redirect' => lynbro_login_guard_sanitize_slug( $redirect ),
	);
}

/**
 * Is there a WPS Hide Login address we are not using yet?
 *
 * @return bool
 */
function lynbro_login_guard_wps_offer() {
	$wps = lynbro_login_guard_wps_settings();
	if ( '' === $wps['slug'] ) {
		return false;
	}
	return ! lynbro_login_guard_option( 'hide_login' ) || $wps['slug'] !== (string) lynbro_login_guard_option( 'login_slug' );
}

/**
 * Copy WPS Hide Login's address and its /wp-admin/ behaviour into our settings.
 *
 * @return string Empty on success, otherwise why it could not be used.
 */
function lynbro_login_guard_import_wps() {
	$wps = lynbro_login_guard_wps_settings();
	if ( '' === $wps['slug'] ) {
		return __( 'WPS Hide Login has no address stored on this site.', 'lynbro-login-guard' );
	}
	$problem = lynbro_login_guard_slug_problem( $wps['slug'] );
	if ( '' !== $problem ) {
		return $problem;
	}

	$options               = lynbro_login_guard_options();
	$options['login_slug'] = $wps['slug'];
	$options['hide_login'] = 1;
	// WPS sends a stranger at /wp-admin/ to home_url( whl_redirect_admin ),
	// "404" unless the owner changed it. Our nearest match for a real page is
	// the custom destination; for "404" it is our own 404.
	if ( '' !== $wps['redirect'] && '404' !== $wps['redirect'] ) {
		$options['hidden_behaviour']    = 'custom';
		$options['hidden_redirect_url'] = home_url( '/' . $wps['redirect'] . '/' );
	} else {
		$options['hidden_behaviour'] = '404';
	}
	if ( lynbro_login_guard_uses_network_settings() ) {
		update_site_option( LYNBRO_LOGIN_GUARD_NETWORK_OPTION, $options );
	} else {
		update_option( LYNBRO_LOGIN_GUARD_OPTION, $options );
	}
	lynbro_login_guard_flush_options_cache();
	return '';
}
