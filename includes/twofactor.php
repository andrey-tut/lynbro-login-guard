<?php
/**
 * Two-factor sign-in with an authenticator app.
 *
 * The password is checked by WordPress exactly as it always was. Only once it
 * has passed does this file step in: the sign-in cookie is cleared again, a
 * second screen asks for the six digits, and the cookie is only issued when
 * they are right. Doing it after the password rather than instead of it means
 * a wrong code never reveals whether the password was right, and a site with
 * this switched on still behaves like WordPress everywhere else.
 *
 * Nothing here talks to a service. A code is a hash of a secret and the clock,
 * worked out on both sides independently, which is the whole appeal of TOTP.
 *
 * Two things exist purely so that nobody gets locked out of their own site:
 * ten single-use recovery codes, and an administrator's ability to switch
 * two-factor off for another account. Both are recorded in the journal.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

define( 'LYNBRO_LOGIN_GUARD_META_SECRET', 'lynbro_lg_totp_secret' );
define( 'LYNBRO_LOGIN_GUARD_META_ENABLED', 'lynbro_lg_totp_enabled' );
define( 'LYNBRO_LOGIN_GUARD_META_LAST_STEP', 'lynbro_lg_totp_last_step' );
define( 'LYNBRO_LOGIN_GUARD_META_CODES', 'lynbro_lg_backup_codes' );
define( 'LYNBRO_LOGIN_GUARD_META_NONCE', 'lynbro_lg_login_nonce' );

/**
 * Is two-factor switched on for this account?
 *
 * @param int $user_id User id.
 * @return bool
 */
function lynbro_login_guard_2fa_active( $user_id ) {
	if ( lynbro_login_guard_disabled() || ! lynbro_login_guard_option( 'twofactor' ) ) {
		return false;
	}
	if ( ! get_user_meta( (int) $user_id, LYNBRO_LOGIN_GUARD_META_ENABLED, true ) ) {
		return false;
	}
	return '' !== (string) get_user_meta( (int) $user_id, LYNBRO_LOGIN_GUARD_META_SECRET, true );
}

/**
 * May this account holder not switch their own second factor off?
 *
 * True when the role must use it and the person looking is the holder. An
 * administrator looking at somebody else's profile can still reset it.
 *
 * @param WP_User $user The account.
 * @return bool
 */
function lynbro_login_guard_2fa_locked_on( $user ) {
	return $user instanceof WP_User
		&& get_current_user_id() === (int) $user->ID
		&& lynbro_login_guard_2fa_required_for( $user );
}

/**
 * Roles the owner said must use two-factor.
 *
 * @return string[]
 */
function lynbro_login_guard_2fa_required_roles() {
	$raw = (string) lynbro_login_guard_option( 'twofactor_roles', '' );
	return array_values( array_filter( array_map( 'trim', explode( ',', $raw ) ) ) );
}

/**
 * Is this account one that has to use two-factor?
 *
 * @param WP_User|int $user User or id.
 * @return bool
 */
function lynbro_login_guard_2fa_required_for( $user ) {
	$user = $user instanceof WP_User ? $user : get_user_by( 'id', (int) $user );
	if ( ! $user || ! $user->exists() ) {
		return false;
	}
	$required = lynbro_login_guard_2fa_required_roles();
	if ( ! $required ) {
		return false;
	}
	return (bool) array_intersect( (array) $user->roles, $required );
}

/* -------------------------------------------------------------------------
 * The second screen
 * ---------------------------------------------------------------------- */

/**
 * The password was right. Ask for the code before letting anybody in.
 *
 * @param string  $login Username.
 * @param WP_User $user  The account.
 * @return void
 */
function lynbro_login_guard_challenge( $login, $user = null ) {
	unset( $login );
	if ( ! $user instanceof WP_User || ! lynbro_login_guard_2fa_active( $user->ID ) ) {
		return;
	}
	// Not an interactive sign-in: cron, WP-CLI and application passwords never
	// reach a form, so there is nobody to ask.
	if ( defined( 'WP_CLI' ) || defined( 'DOING_CRON' ) ) {
		return;
	}

	wp_clear_auth_cookie();
	lynbro_login_guard_render_challenge( $user );
	exit;
}
add_action( 'wp_login', 'lynbro_login_guard_challenge', 5, 2 );

/**
 * A one-shot token that says "this browser just got the password right".
 *
 * Stored against the account with an expiry, so it cannot be replayed and does
 * not survive a walk away from the keyboard.
 *
 * @param int $user_id User id.
 * @return string
 */
function lynbro_login_guard_issue_login_nonce( $user_id ) {
	$nonce = wp_generate_password( 32, false, false );
	update_user_meta(
		(int) $user_id,
		LYNBRO_LOGIN_GUARD_META_NONCE,
		array(
			'hash'    => wp_hash( $nonce ),
			'expires' => time() + ( 15 * MINUTE_IN_SECONDS ),
		)
	);
	return $nonce;
}

/**
 * Is this the token we just issued to this account?
 *
 * @param int    $user_id User id.
 * @param string $nonce   Token from the form.
 * @return bool
 */
function lynbro_login_guard_check_login_nonce( $user_id, $nonce ) {
	$stored = get_user_meta( (int) $user_id, LYNBRO_LOGIN_GUARD_META_NONCE, true );
	if ( ! is_array( $stored ) || empty( $stored['hash'] ) || empty( $stored['expires'] ) ) {
		return false;
	}
	if ( time() > (int) $stored['expires'] ) {
		delete_user_meta( (int) $user_id, LYNBRO_LOGIN_GUARD_META_NONCE );
		return false;
	}
	return hash_equals( (string) $stored['hash'], wp_hash( (string) $nonce ) );
}

/**
 * Draw the "enter your code" screen, on WordPress's own sign-in furniture.
 *
 * @param WP_User  $user  The account.
 * @param WP_Error $error Something to say above the field.
 * @return void
 */
function lynbro_login_guard_render_challenge( $user, $error = null ) {
	$nonce = lynbro_login_guard_issue_login_nonce( $user->ID );

	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- carried through from the sign-in form core already validated; sanitised and only used as a redirect target.
	$redirect_to = isset( $_REQUEST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ) : admin_url();
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- same.
	$remember = ! empty( $_REQUEST['rememberme'] );

	lynbro_login_guard_no_cache();

	login_header( __( 'Two-factor sign-in', 'lynbro-login-guard' ), '', $error );
	?>
	<form name="lynbro_login_guard_2fa" id="loginform" method="post"
		action="<?php echo esc_url( add_query_arg( 'action', 'lynbro_login_guard_2fa', wp_login_url() ) ); ?>">
		<input type="hidden" name="lynbro_lg_user" value="<?php echo esc_attr( (string) $user->ID ); ?>" />
		<input type="hidden" name="lynbro_lg_nonce" value="<?php echo esc_attr( $nonce ); ?>" />
		<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />
		<input type="hidden" name="rememberme" value="<?php echo esc_attr( $remember ? '1' : '' ); ?>" />

		<p>
			<label for="lynbro_lg_code"><?php esc_html_e( 'Code from your authenticator app', 'lynbro-login-guard' ); ?></label>
			<input type="text" name="lynbro_lg_code" id="lynbro_lg_code" class="input"
				value="" size="20" autocomplete="one-time-code" inputmode="numeric"
				pattern="[0-9A-Za-z]*" autofocus="autofocus" />
		</p>
		<p class="description">
			<?php esc_html_e( 'Six digits from the app. If you cannot reach it, type one of your recovery codes instead — each one works once.', 'lynbro-login-guard' ); ?>
		</p>
		<p class="submit">
			<input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large"
				value="<?php esc_attr_e( 'Continue', 'lynbro-login-guard' ); ?>" />
		</p>
	</form>
	<p id="backtoblog">
		<a href="<?php echo esc_url( home_url( '/' ) ); ?>"><?php
			/* translators: %s: site name. */
			echo esc_html( sprintf( __( '&larr; Go to %s', 'lynbro-login-guard' ), get_bloginfo( 'name', 'display' ) ) );
		?></a>
	</p>
	<?php
	login_footer( 'lynbro_lg_code' );
}

/**
 * Handle the code that came back.
 *
 * @return void
 */
function lynbro_login_guard_validate_challenge() {
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- the one-shot login token below is this form's nonce; it is checked before anything else is read.
	$user_id = isset( $_POST['lynbro_lg_user'] ) ? absint( wp_unslash( $_POST['lynbro_lg_user'] ) ) : 0;
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- same.
	$nonce = isset( $_POST['lynbro_lg_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['lynbro_lg_nonce'] ) ) : '';

	$user = $user_id ? get_user_by( 'id', $user_id ) : null;
	if ( ! $user || ! lynbro_login_guard_check_login_nonce( $user_id, $nonce ) ) {
		wp_safe_redirect( wp_login_url() );
		exit;
	}

	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- the login token above gates this handler.
	$code = isset( $_POST['lynbro_lg_code'] ) ? sanitize_text_field( wp_unslash( $_POST['lynbro_lg_code'] ) ) : '';
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- same.
	$redirect_to = isset( $_POST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_POST['redirect_to'] ) ) : admin_url();
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- same.
	$remember = ! empty( $_POST['rememberme'] );

	$accepted = lynbro_login_guard_accept_code( $user, $code );

	if ( ! $accepted ) {
		delete_user_meta( $user->ID, LYNBRO_LOGIN_GUARD_META_NONCE );

		lynbro_login_guard_log(
			array(
				'event'       => 'twofactor',
				'outcome'     => 'refused',
				'username'    => $user->user_login,
				'user_id'     => $user->ID,
				'reason_code' => 'bad_code',
				'reason'      => __( 'The password was right but the two-factor code was not. The code may simply be stale — they last thirty seconds.', 'lynbro-login-guard' ),
			)
		);
		// A wrong second factor counts towards the lockout just like a wrong
		// password, or it would be an unlimited guessing game against six digits.
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's own hook, fired deliberately: a wrong second factor is a failed sign-in and every limiter listening for one should hear it.
		do_action( 'wp_login_failed', $user->user_login, new WP_Error( 'lynbro_login_guard_2fa', __( 'Wrong code.', 'lynbro-login-guard' ) ) );

		$error = new WP_Error( 'lynbro_login_guard_2fa', __( '<strong>Error:</strong> That code did not work. Codes change every thirty seconds — try the current one.', 'lynbro-login-guard' ) );
		lynbro_login_guard_screen_message( $error->get_error_message() );
		lynbro_login_guard_render_challenge( $user, $error );
		exit;
	}

	delete_user_meta( $user->ID, LYNBRO_LOGIN_GUARD_META_NONCE );

	lynbro_login_guard_log(
		array(
			'event'       => 'twofactor_ok',
			'outcome'     => 'allowed',
			'username'    => $user->user_login,
			'user_id'     => $user->ID,
			'reason_code' => 'backup' === $accepted ? 'backup_code' : 'totp',
			'reason'      => 'backup' === $accepted
				? __( 'Signed in with a recovery code, which has now been used up.', 'lynbro-login-guard' )
				: __( 'Signed in with a code from the authenticator app.', 'lynbro-login-guard' ),
		)
	);

	wp_set_auth_cookie( $user->ID, $remember );
	do_action( 'lynbro_login_guard_2fa_passed', $user );

	wp_safe_redirect( '' !== $redirect_to ? $redirect_to : admin_url() );
	exit;
}
add_action( 'login_form_lynbro_login_guard_2fa', 'lynbro_login_guard_validate_challenge' );

/**
 * Is this a code we accept for this account?
 *
 * @param WP_User $user The account.
 * @param string  $code What the person typed.
 * @return string '' when refused, 'totp' or 'backup' when accepted.
 */
function lynbro_login_guard_accept_code( $user, $code ) {
	$code   = trim( (string) $code );
	$secret = (string) get_user_meta( $user->ID, LYNBRO_LOGIN_GUARD_META_SECRET, true );
	if ( '' === $code || '' === $secret ) {
		return '';
	}

	$window = (int) lynbro_login_guard_option( 'twofactor_window' );
	$step   = lynbro_login_guard_totp_verify( $secret, $code, $window );

	if ( $step ) {
		// A code is good for thirty seconds, which is long enough for somebody
		// who read it over a shoulder to use it twice. Remembering the last step
		// accepted makes each code work exactly once.
		$last = (int) get_user_meta( $user->ID, LYNBRO_LOGIN_GUARD_META_LAST_STEP, true );
		if ( $step <= $last ) {
			return '';
		}
		update_user_meta( $user->ID, LYNBRO_LOGIN_GUARD_META_LAST_STEP, $step );
		return 'totp';
	}

	return lynbro_login_guard_spend_backup_code( $user, $code ) ? 'backup' : '';
}

/* -------------------------------------------------------------------------
 * Recovery codes
 * ---------------------------------------------------------------------- */

/**
 * Make a fresh set of recovery codes, replacing any that existed.
 *
 * Only the hashes are kept, so the plain codes are shown once and cannot be
 * recovered afterwards — including by us.
 *
 * @param int $user_id User id.
 * @param int $count   How many to make.
 * @return string[] The plain codes, to show once.
 */
function lynbro_login_guard_new_backup_codes( $user_id, $count = 10 ) {
	$plain  = array();
	$hashed = array();
	for ( $i = 0; $i < max( 1, (int) $count ); $i++ ) {
		$code     = strtolower( wp_generate_password( 10, false, false ) );
		$plain[]  = $code;
		$hashed[] = wp_hash_password( $code );
	}
	update_user_meta( (int) $user_id, LYNBRO_LOGIN_GUARD_META_CODES, $hashed );
	return $plain;
}

/**
 * How many recovery codes this account has left.
 *
 * @param int $user_id User id.
 * @return int
 */
function lynbro_login_guard_backup_codes_left( $user_id ) {
	$codes = get_user_meta( (int) $user_id, LYNBRO_LOGIN_GUARD_META_CODES, true );
	return is_array( $codes ) ? count( $codes ) : 0;
}

/**
 * Use up a recovery code, if it is one.
 *
 * @param WP_User $user The account.
 * @param string  $code What the person typed.
 * @return bool
 */
function lynbro_login_guard_spend_backup_code( $user, $code ) {
	$codes = get_user_meta( $user->ID, LYNBRO_LOGIN_GUARD_META_CODES, true );
	if ( ! is_array( $codes ) || ! $codes ) {
		return false;
	}
	$candidate = strtolower( (string) preg_replace( '/\s+/', '', (string) $code ) );

	foreach ( $codes as $index => $hash ) {
		if ( wp_check_password( $candidate, (string) $hash ) ) {
			unset( $codes[ $index ] );
			update_user_meta( $user->ID, LYNBRO_LOGIN_GUARD_META_CODES, array_values( $codes ) );
			return true;
		}
	}
	return false;
}

/* -------------------------------------------------------------------------
 * The routes that never see the second screen
 * ---------------------------------------------------------------------- */

/**
 * XML-RPC hands over a username and password with no way to ask for anything
 * else, so an account with two-factor cannot sign in that way at all.
 *
 * Application passwords are deliberately left working: they are per-application
 * credentials the account holder created and can revoke one at a time, which is
 * the answer to this problem rather than a hole in it.
 *
 * @param null|WP_User|WP_Error $user     Result so far.
 * @param string                $username Submitted username.
 * @return null|WP_User|WP_Error
 */
function lynbro_login_guard_block_xmlrpc_for_2fa( $user, $username ) {
	unset( $username );
	if ( ! defined( 'XMLRPC_REQUEST' ) || ! XMLRPC_REQUEST ) {
		return $user;
	}
	if ( ! $user instanceof WP_User || ! lynbro_login_guard_2fa_active( $user->ID ) ) {
		return $user;
	}
	return new WP_Error(
		'lynbro_login_guard_2fa_required',
		__( 'This account uses two-factor sign-in, which XML-RPC cannot ask for. Use an application password instead.', 'lynbro-login-guard' )
	);
}
add_filter( 'authenticate', 'lynbro_login_guard_block_xmlrpc_for_2fa', 50, 2 );

/**
 * Send somebody whose role requires two-factor to the page where they set it up.
 *
 * They are not refused entry — refusing would lock out every account the moment
 * the setting is switched on, including the one doing the switching. They are
 * taken to the right screen instead, every time, until it is done.
 *
 * @param string           $redirect_to Where the sign-in was heading.
 * @param string           $requested   What was originally asked for.
 * @param WP_User|WP_Error $user        The account.
 * @return string
 */
function lynbro_login_guard_push_to_enrolment( $redirect_to, $requested, $user ) {
	unset( $requested );
	if ( ! $user instanceof WP_User ) {
		return $redirect_to;
	}
	if ( ! lynbro_login_guard_2fa_required_for( $user ) || lynbro_login_guard_2fa_active( $user->ID ) ) {
		return $redirect_to;
	}
	return admin_url( 'profile.php#lynbro-login-guard-2fa' );
}
add_filter( 'login_redirect', 'lynbro_login_guard_push_to_enrolment', 20, 3 );

/**
 * Switch two-factor off for an account, and say who did it.
 *
 * @param int $user_id User id.
 * @param int $actor   Who asked for it.
 * @return void
 */
function lynbro_login_guard_disable_2fa( $user_id, $actor = 0 ) {
	$user = get_user_by( 'id', (int) $user_id );
	delete_user_meta( (int) $user_id, LYNBRO_LOGIN_GUARD_META_ENABLED );
	delete_user_meta( (int) $user_id, LYNBRO_LOGIN_GUARD_META_SECRET );
	delete_user_meta( (int) $user_id, LYNBRO_LOGIN_GUARD_META_CODES );
	delete_user_meta( (int) $user_id, LYNBRO_LOGIN_GUARD_META_LAST_STEP );
	delete_user_meta( (int) $user_id, LYNBRO_LOGIN_GUARD_META_NONCE );

	$actor_user = $actor ? get_user_by( 'id', (int) $actor ) : null;
	lynbro_login_guard_log(
		array(
			'event'       => 'released',
			'outcome'     => 'changed',
			'username'    => $user ? $user->user_login : '',
			'user_id'     => (int) $user_id,
			'reason_code' => 'twofactor_off',
			'reason'      => $actor_user && (int) $actor !== (int) $user_id
				? sprintf(
					/* translators: %s: username of the administrator who did it. */
					__( 'Two-factor sign-in was switched off for this account by %s.', 'lynbro-login-guard' ),
					$actor_user->user_login
				)
				: __( 'Two-factor sign-in was switched off for this account.', 'lynbro-login-guard' ),
		)
	);
}

/**
 * Deleting an account takes its two-factor data with it.
 *
 * @param int $user_id User id.
 * @return void
 */
function lynbro_login_guard_forget_user( $user_id ) {
	foreach ( array(
		LYNBRO_LOGIN_GUARD_META_ENABLED,
		LYNBRO_LOGIN_GUARD_META_SECRET,
		LYNBRO_LOGIN_GUARD_META_CODES,
		LYNBRO_LOGIN_GUARD_META_LAST_STEP,
		LYNBRO_LOGIN_GUARD_META_NONCE,
	) as $meta_key ) {
		delete_user_meta( (int) $user_id, $meta_key );
	}
}
add_action( 'delete_user', 'lynbro_login_guard_forget_user' );
