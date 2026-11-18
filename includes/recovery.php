<?php
/**
 * Getting back in.
 *
 * This file exists because of one complaint, repeated in a thousand support
 * threads about every plugin that has ever moved wp-login.php: "I changed the
 * address and now I cannot get in." The usual answer is to rename the plugin's
 * folder over FTP, which most site owners have never done and should not have
 * to learn under pressure.
 *
 * So there are three ways back, in order of how calm you still are:
 *
 * 1. The address is on screen, large, on the plugin's own page — and it is
 *    e-mailed to the site's administration address whenever it changes.
 * 2. WP-CLI: `wp lynbro-login-guard url` prints it, `wp lynbro-login-guard off`
 *    puts the door back where WordPress left it.
 * 3. One line in wp-config.php switches the whole thing off:
 *        define( 'LYNBRO_LOGIN_GUARD_DISABLE', true );
 *    Nothing is deleted; the settings are still there when it comes back out.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Has the site owner switched the plugin's guards off in wp-config.php?
 *
 * @return bool
 */
function lynbro_login_guard_disabled() {
	return defined( 'LYNBRO_LOGIN_GUARD_DISABLE' ) && LYNBRO_LOGIN_GUARD_DISABLE;
}

/**
 * The line to paste into wp-config.php, ready to copy.
 *
 * @return string
 */
function lynbro_login_guard_escape_hatch_line() {
	return "define( 'LYNBRO_LOGIN_GUARD_DISABLE', true );";
}

/**
 * Notice the login address changing, and tell the owner where it went.
 *
 * The mail goes to the site's own administration address using the site's own
 * mail setup. Nothing is sent to us, and the message contains the address of a
 * page anybody can already reach — it is a reminder, not a secret handed to a
 * third party. It can be switched off.
 *
 * @param mixed $old Previous option value.
 * @param mixed $new New option value.
 * @return void
 */
function lynbro_login_guard_watch_slug_change( $old, $new ) {
	$old = is_array( $old ) ? $old : array();
	$new = is_array( $new ) ? $new : array();

	$was = array(
		'on'   => ! empty( $old['hide_login'] ),
		'slug' => isset( $old['login_slug'] ) ? (string) $old['login_slug'] : '',
	);
	$now = array(
		'on'   => ! empty( $new['hide_login'] ),
		'slug' => isset( $new['login_slug'] ) ? (string) $new['login_slug'] : '',
	);
	if ( $was === $now ) {
		return;
	}

	lynbro_login_guard_flush_options_cache();

	$url = $now['on'] && '' !== $now['slug']
		? lynbro_login_guard_trailingslash( home_url( '/', 'login' ) . $now['slug'] )
		: lynbro_login_guard_login_url();

	lynbro_login_guard_log(
		array(
			'event'       => 'slug_changed',
			'outcome'     => 'changed',
			'user_id'     => get_current_user_id(),
			'username'    => wp_get_current_user() ? wp_get_current_user()->user_login : '',
			'reason_code' => 'slug_changed',
			'reason'      => $now['on']
				/* translators: %s: the new sign-in address. */
				? sprintf( __( 'The sign-in address is now %s. wp-login.php no longer shows the form.', 'lynbro-login-guard' ), $url )
				: __( 'The sign-in address is back to wp-login.php.', 'lynbro-login-guard' ),
			'detail'      => $url,
		)
	);

	if ( ! lynbro_login_guard_option( 'email_on_change' ) ) {
		return;
	}
	lynbro_login_guard_mail_new_address( $url, $now['on'] );
}
add_action( 'update_option_' . LYNBRO_LOGIN_GUARD_OPTION, 'lynbro_login_guard_watch_slug_change', 10, 2 );

/**
 * The network's address changed: same journal row and mail, from the main site.
 *
 * @param string $option Option name.
 * @param mixed  $value  New value.
 * @param mixed  $old    Old value.
 * @return void
 */
function lynbro_login_guard_watch_network_slug_change( $option, $value, $old ) {
	unset( $option );
	lynbro_login_guard_watch_slug_change( $old, $value );
}
add_action( 'update_site_option_' . LYNBRO_LOGIN_GUARD_NETWORK_OPTION, 'lynbro_login_guard_watch_network_slug_change', 10, 3 );

/**
 * Write the "here is your sign-in address" mail.
 *
 * @param string $url    The address that now works.
 * @param bool   $hidden Whether the address is a custom one.
 * @return void
 */
function lynbro_login_guard_mail_new_address( $url, $hidden ) {
	$site  = wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES );
	$to    = (string) get_option( 'admin_email' );
	if ( '' === $to ) {
		return;
	}

	/* translators: %s: the site name. */
	$subject = sprintf( __( '[%s] The sign-in address has changed', 'lynbro-login-guard' ), $site );

	$lines = array();
	if ( $hidden ) {
		$lines[] = __( 'The WordPress sign-in page on this site has been moved. From now on it answers here:', 'lynbro-login-guard' );
		$lines[] = '';
		$lines[] = $url;
		$lines[] = '';
		$lines[] = __( 'Save this address. wp-login.php no longer shows the sign-in form.', 'lynbro-login-guard' );
		$lines[] = '';
		$lines[] = __( 'If you ever cannot get in, add this one line to wp-config.php and the sign-in page goes back to where WordPress put it. No settings are lost:', 'lynbro-login-guard' );
		$lines[] = '';
		$lines[] = '    ' . lynbro_login_guard_escape_hatch_line();
	} else {
		$lines[] = __( 'The WordPress sign-in page on this site is no longer hidden. It answers at its usual address again:', 'lynbro-login-guard' );
		$lines[] = '';
		$lines[] = $url;
	}
	$lines[] = '';
	$lines[] = __( 'This message was sent by Lynbro Login Guard, from your own site. Nothing was sent anywhere else. You can switch these messages off in the plugin settings.', 'lynbro-login-guard' );

	wp_mail( $to, $subject, implode( "\n", $lines ) );
}

/**
 * Everything a person needs to know to get back in, in one array.
 *
 * Used by the overview screen and by WP-CLI, so the two can never drift.
 *
 * @return array<string,mixed>
 */
function lynbro_login_guard_recovery_facts() {
	return array(
		'disabled_by_constant' => lynbro_login_guard_disabled(),
		'hiding'               => lynbro_login_guard_hiding(),
		'login_url'            => lynbro_login_guard_login_url(),
		'escape_hatch'         => lynbro_login_guard_escape_hatch_line(),
		'wp_config_path'       => lynbro_login_guard_wp_config_path(),
		'email_on_change'      => (bool) lynbro_login_guard_option( 'email_on_change' ),
		'admin_email'          => (string) get_option( 'admin_email' ),
	);
}

/**
 * Where wp-config.php lives on this install, so the instruction is actionable.
 *
 * WordPress allows it one level above the install, which is exactly the case
 * where "edit wp-config.php" sends somebody looking in the wrong folder.
 *
 * @return string
 */
function lynbro_login_guard_wp_config_path() {
	if ( file_exists( ABSPATH . 'wp-config.php' ) ) {
		return ABSPATH . 'wp-config.php';
	}
	$parent = dirname( ABSPATH ) . '/wp-config.php';
	if ( file_exists( $parent ) ) {
		return $parent;
	}
	return ABSPATH . 'wp-config.php';
}
