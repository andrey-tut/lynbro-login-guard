<?php
/**
 * The small changes that stop a sign-in page from answering questions.
 *
 * Every setting here is off or on for a reason that is written on the settings
 * screen next to it, and every one of them is reversible in a click. None of
 * them scans, cleans or rewrites anything: this plugin guards the front door
 * and does not pretend to be a security suite.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Say the same thing whatever went wrong.
 *
 * WordPress is helpful by default: "unknown username" and "the password you
 * entered for the username X is incorrect" are two different sentences, and the
 * difference tells a stranger which usernames exist. One sentence for both ends
 * that, and costs a real visitor nothing they cannot work out.
 *
 * @param WP_Error $errors Errors from the sign-in attempt.
 * @return WP_Error
 */
function lynbro_login_guard_uniform_login_errors( $errors ) {
	if ( ! lynbro_login_guard_option( 'uniform_errors' ) || lynbro_login_guard_disabled() ) {
		return $errors;
	}
	if ( ! is_wp_error( $errors ) || ! $errors->has_errors() ) {
		return $errors;
	}

	$tell_tales = array(
		'invalid_username',
		'invalid_email',
		'incorrect_password',
		'invalidcombo',
		'empty_password',
		'empty_username',
	);
	$codes = $errors->get_error_codes();
	if ( ! array_intersect( $codes, $tell_tales ) ) {
		return $errors; // Our own refusals, and anything else, are left alone.
	}

	$replacement = new WP_Error();
	$replacement->add(
		'lynbro_login_guard_invalid',
		__( '<strong>Error:</strong> The username or password is not right.', 'lynbro-login-guard' )
	);
	foreach ( $codes as $code ) {
		if ( ! in_array( $code, $tell_tales, true ) ) {
			foreach ( $errors->get_error_messages( $code ) as $message ) {
				$replacement->add( $code, $message );
			}
		}
	}
	return $replacement;
}
add_filter( 'wp_login_errors', 'lynbro_login_guard_uniform_login_errors', 20 );

/**
 * Sentences this plugin put on the sign-in screen during this request.
 *
 * @param string|null $message A sentence to remember; null only reads.
 * @param bool        $reset   Forget what was remembered (tests, long-running workers).
 * @return string[]
 */
function lynbro_login_guard_screen_message( $message = null, $reset = false ) {
	static $messages = array();
	if ( $reset ) {
		$messages = array();
	}
	if ( null !== $message && '' !== (string) $message && ! in_array( (string) $message, $messages, true ) ) {
		$messages[] = (string) $message;
	}
	return $messages;
}

/**
 * Keep "Too many attempts" and "That code did not work" on screen when a
 * site-wide snippet replaces every sign-in error with one sentence.
 *
 * add_filter( 'login_errors', fn() => 'Wrong login' ) is one of the most copied
 * hardening tips. It also swallows the lockout and the two-factor messages, so
 * a locked-out owner keeps typing the right password for twenty minutes, and a
 * stale authenticator code reads as a wrong password. Neither sentence says
 * whether an account exists, so they are put back; every other message stays
 * as the snippet wants it.
 *
 * @param string $errors Error markup about to be shown.
 * @return string
 */
function lynbro_login_guard_keep_own_errors( $errors ) {
	$own = lynbro_login_guard_screen_message();
	if ( ! $own ) {
		return $errors;
	}
	foreach ( $own as $message ) {
		if ( false !== strpos( (string) $errors, $message ) ) {
			return $errors;
		}
	}
	return '<p>' . implode( '</p><p>', $own ) . '</p>';
}
add_filter( 'login_errors', 'lynbro_login_guard_keep_own_errors', PHP_INT_MAX );

/**
 * The lost-password screen confirms which addresses have accounts.
 *
 * Core answers "There is no account with that username or email address",
 * which turns the form into a free account-existence oracle. The fix is not to
 * hide the message but to take the branch away: when the address is unknown,
 * send the visitor to the same "check your email" screen a real account gets.
 * That is the sentence the screen was always meant to end on, and it is true
 * either way — an e-mail was sent if there was anywhere to send it.
 *
 * Done here rather than on `lostpassword_errors` because core adds the
 * telling error *after* that filter has run, so there is nothing to remove.
 *
 * @param WP_Error      $errors    Errors so far.
 * @param WP_User|false $user_data The account, when one was found.
 * @return void
 */
function lynbro_login_guard_quiet_lostpassword( $errors, $user_data = false ) {
	global $pagenow;

	if ( ! lynbro_login_guard_option( 'uniform_errors' ) || lynbro_login_guard_disabled() ) {
		return;
	}
	if ( $user_data ) {
		return; // A real account: core carries on and sends the mail.
	}
	if ( is_wp_error( $errors ) && $errors->has_errors() ) {
		return; // An empty field, say. That message gives nothing away.
	}
	// Only the public form. retrieve_password() is also called from the users
	// list in the admin, where an administrator should get the real answer.
	if ( 'wp-login.php' !== (string) $pagenow ) {
		return;
	}
	if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) ) {
		return;
	}

	lynbro_login_guard_log(
		array(
			'event'       => 'blocked',
			'outcome'     => 'quiet',
			'reason_code' => 'lostpassword_unknown',
			'reason'      => __( 'A password reset was asked for an account that does not exist. The visitor was shown the same screen a real account gets, so the form cannot be used to find out which accounts exist.', 'lynbro-login-guard' ),
		)
	);

	wp_safe_redirect( site_url( 'wp-login.php?checkemail=confirm', 'login' ) );
	exit;
}
add_action( 'lostpassword_post', 'lynbro_login_guard_quiet_lostpassword', 20, 2 );

/**
 * Stop /?author=1 from handing back a username.
 *
 * @return void
 */
function lynbro_login_guard_block_author_scan() {
	if ( ! lynbro_login_guard_option( 'block_author_scan' ) || lynbro_login_guard_disabled() ) {
		return;
	}
	if ( is_admin() || is_user_logged_in() ) {
		return;
	}
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- reading a public query variable to decide whether to answer it.
	if ( ! isset( $_GET['author'] ) ) {
		return;
	}
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- same.
	$author = sanitize_text_field( wp_unslash( $_GET['author'] ) );
	if ( '' === $author || ! is_numeric( $author ) ) {
		return; // A name in the URL gives nothing away; a number enumerates.
	}
	lynbro_login_guard_no_cache();
	wp_safe_redirect( home_url( '/' ), 302 );
	exit;
}
add_action( 'template_redirect', 'lynbro_login_guard_block_author_scan', 1 );

/**
 * Stop the REST users route from listing accounts to strangers.
 *
 * Off by default: some themes and block patterns read it, and breaking a site
 * to hide a list of display names is a poor trade unless the owner asks for it.
 *
 * @param mixed           $result  Response to replace the request with.
 * @param mixed           $server  Server instance.
 * @param WP_REST_Request $request The request.
 * @return mixed
 */
function lynbro_login_guard_block_rest_users( $result, $server, $request ) {
	unset( $server );
	if ( ! lynbro_login_guard_option( 'block_rest_users' ) || lynbro_login_guard_disabled() ) {
		return $result;
	}
	if ( is_user_logged_in() || ! $request instanceof WP_REST_Request ) {
		return $result;
	}
	if ( 0 !== strpos( (string) $request->get_route(), '/wp/v2/users' ) ) {
		return $result;
	}
	return new WP_Error(
		'rest_user_cannot_view',
		__( 'Sorry, you are not allowed to list users.', 'lynbro-login-guard' ),
		array( 'status' => rest_authorization_required_code() )
	);
}
add_filter( 'rest_pre_dispatch', 'lynbro_login_guard_block_rest_users', 10, 3 );

/**
 * Switch XML-RPC off.
 *
 * Off by default, because the WordPress mobile apps, Jetpack and a fair number
 * of publishing tools use it. A site that uses none of them loses nothing by
 * closing it, and closes the one sign-in route that never sees this plugin's
 * screen.
 *
 * @param bool $enabled Whether XML-RPC is on.
 * @return bool
 */
function lynbro_login_guard_xmlrpc_enabled( $enabled ) {
	if ( lynbro_login_guard_disabled() ) {
		return $enabled;
	}
	return lynbro_login_guard_option( 'disable_xmlrpc' ) ? false : $enabled;
}
add_filter( 'xmlrpc_enabled', 'lynbro_login_guard_xmlrpc_enabled' );

/**
 * Drop the XML-RPC discovery header when XML-RPC is off.
 *
 * @param array<string,string> $headers Response headers.
 * @return array<string,string>
 */
function lynbro_login_guard_drop_pingback_header( $headers ) {
	if ( lynbro_login_guard_option( 'disable_xmlrpc' ) && ! lynbro_login_guard_disabled() ) {
		unset( $headers['X-Pingback'] );
	}
	return $headers;
}
add_filter( 'wp_headers', 'lynbro_login_guard_drop_pingback_header' );
