<?php
/**
 * What happens when somebody tries to sign in.
 *
 * One gate runs before the password is checked and one runs after it fails.
 * The order matters and is worth stating: the cheap, certain refusals — a
 * lockout that is already running, an address on the deny list, a country the
 * owner ruled out, a username they said never signs in — happen first, so that
 * a flood costs a lookup rather than a password hash.
 *
 * Two counters run side by side and answer different questions. The one keyed
 * on the address answers "is this machine hammering us"; the one keyed on the
 * username answers "is this account being worked on from everywhere at once".
 * A password-spraying bot defeats the first and is caught by the second.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Build the error a refused visitor sees.
 *
 * @param string $code   Short code appended to the error code, for other plugins.
 * @param string $detail The sentence shown on the sign-in screen. Kept vague
 *                       about which rule fired: the journal has the detail, the
 *                       person on the wrong side of the door does not need it.
 * @return WP_Error
 */
function lynbro_login_guard_refuse( $code, $detail ) {
	$detail = wp_kses_post( $detail );
	lynbro_login_guard_screen_message( $detail );
	return new WP_Error( 'lynbro_login_guard_' . $code, $detail );
}

/**
 * The gate that runs before the password is checked.
 *
 * @param null|WP_User|WP_Error $user     Result so far.
 * @param string                $username Submitted username.
 * @return null|WP_User|WP_Error
 */
function lynbro_login_guard_pre_authenticate( $user, $username ) {
	$username = trim( (string) $username );

	// An internal authenticate() call with nothing posted is not a sign-in form.
	if ( '' === $username ) {
		return $user;
	}
	if ( lynbro_login_guard_disabled() ) {
		return $user;
	}
	if ( lynbro_login_guard_ip_is_trusted() ) {
		return $user;
	}

	$ip = lynbro_login_guard_client_ip();

	// 1. An address the owner has ruled out entirely.
	$denied = lynbro_login_guard_ip_in_list( $ip, lynbro_login_guard_list( 'ip_denylist' ) );
	if ( '' !== $denied ) {
		return lynbro_login_guard_stop( 'denied', $username, 'ip_denylist', sprintf(
			/* translators: %s: the deny-list entry that matched. */
			__( 'This address is on your deny list (%s).', 'lynbro-login-guard' ),
			$denied
		) );
	}

	// 2. Country, when the server actually tells us one.
	$country_problem = lynbro_login_guard_country_refusal();
	if ( '' !== $country_problem ) {
		return lynbro_login_guard_stop( 'country', $username, 'country', $country_problem );
	}

	// 3. A username the owner said never signs in here.
	if ( lynbro_login_guard_username_is_blocked( $username ) ) {
		return lynbro_login_guard_stop( 'username', $username, 'blocked_username', sprintf(
			/* translators: %s: the username that was refused. */
			__( 'You listed %s as a name that never signs in to this site.', 'lynbro-login-guard' ),
			$username
		) );
	}

	// 4. A lockout that is already running.
	if ( lynbro_login_guard_option( 'limit_attempts' ) ) {
		$block = lynbro_login_guard_block_for( 'ip', $ip );
		if ( ! $block ) {
			$block = lynbro_login_guard_block_for( 'user', $username );
		}
		if ( $block ) {
			$minutes = lynbro_login_guard_block_minutes_left( $block );
			lynbro_login_guard_log(
				array(
					'event'       => 'locked',
					'outcome'     => 'refused',
					'ip'          => $ip,
					'username'    => $username,
					'reason_code' => 'lockout_active',
					'reason'      => (string) $block->reason,
					/* translators: %d: minutes remaining. */
					'detail'      => sprintf( _n( '%d minute left', '%d minutes left', $minutes, 'lynbro-login-guard' ), $minutes ),
				)
			);
			return lynbro_login_guard_refuse( 'locked', sprintf(
				/* translators: %d: number of minutes. */
				_n(
					'<strong>Too many attempts.</strong> Try again in %d minute.',
					'<strong>Too many attempts.</strong> Try again in %d minutes.',
					$minutes,
					'lynbro-login-guard'
				),
				$minutes
			) );
		}
	}

	return $user;
}
add_filter( 'authenticate', 'lynbro_login_guard_pre_authenticate', 20, 2 );

/**
 * Record a hard refusal and turn it into the error the visitor sees.
 *
 * The visitor gets one sentence that says nothing about which rule fired. The
 * owner gets the rule, in the journal, with the value that matched.
 *
 * @param string $code     Short code for the error.
 * @param string $username Submitted username.
 * @param string $reason_code Machine name for the journal.
 * @param string $reason   The sentence written to the journal.
 * @return WP_Error
 */
function lynbro_login_guard_stop( $code, $username, $reason_code, $reason ) {
	lynbro_login_guard_log(
		array(
			'event'       => 'blocked',
			'outcome'     => 'refused',
			'username'    => $username,
			'reason_code' => $reason_code,
			'reason'      => $reason,
		)
	);
	return lynbro_login_guard_refuse( $code, __( '<strong>Error:</strong> Sign-in is not available from here.', 'lynbro-login-guard' ) );
}

/**
 * Is this a username the owner listed as one that never signs in?
 *
 * @param string $username Submitted username.
 * @return bool
 */
function lynbro_login_guard_username_is_blocked( $username ) {
	if ( ! lynbro_login_guard_option( 'block_usernames' ) ) {
		return false;
	}
	$listed = lynbro_login_guard_list( 'blocked_usernames' );
	if ( ! in_array( strtolower( trim( (string) $username ) ), $listed, true ) ) {
		return false;
	}

	// A name on the list that turns out to belong to a real administrator is
	// almost certainly the owner's own account, added before they renamed it.
	// Refusing it would lock them out of their own site, so the list loses.
	$user = get_user_by( 'login', $username );
	if ( $user && user_can( $user, 'manage_options' ) ) {
		return false;
	}
	return true;
}

/**
 * A sign-in failed. Count it, and lock out if the count says so.
 *
 * @param string               $username Submitted username.
 * @param WP_Error|string|null $error    The failure, when core passes one.
 * @return void
 */
function lynbro_login_guard_on_failed_login( $username, $error = null ) {
	if ( lynbro_login_guard_disabled() || lynbro_login_guard_ip_is_trusted() ) {
		return;
	}
	$username = trim( (string) $username );
	$ip       = lynbro_login_guard_client_ip();
	$code     = is_wp_error( $error ) ? (string) $error->get_error_code() : '';

	// The refusals this plugin makes before the password is even checked already
	// have a journal entry of their own. Counting them again would let a
	// locked-out address extend its own lockout simply by knocking. A wrong
	// two-factor code is not on this list: that one is a genuine guess and has
	// to count, or six digits become an unlimited guessing game.
	//
	// The same goes for a refusal another plugin makes after the password was
	// already right — Lynbro Anti-Spam turning away a sign-in it scored as
	// automated. That is not a guess at the password. Counting it let the two
	// plugins feed each other: every anti-spam refusal became a failure here,
	// the failures became a lockout that escalated up to a day, and the person
	// retrying added more anti-spam points with each attempt.
	$already_handled = array(
		'lynbro_login_guard_locked',
		'lynbro_login_guard_denied',
		'lynbro_login_guard_country',
		'lynbro_login_guard_username',
		'lynbro_antispam_blocked',
	);
	/**
	 * Error codes that are not counted as a failed sign-in.
	 *
	 * @param string[] $already_handled Error codes to skip.
	 */
	$already_handled = (array) apply_filters( 'lynbro_login_guard_uncounted_errors', $already_handled );
	if ( in_array( $code, $already_handled, true ) ) {
		return;
	}

	lynbro_login_guard_log(
		array(
			'event'       => 'failed',
			'outcome'     => 'failed',
			'ip'          => $ip,
			'username'    => $username,
			'reason_code' => '' !== $code ? $code : 'invalid_credentials',
			'reason'      => __( 'The username or the password was wrong.', 'lynbro-login-guard' ),
		)
	);

	if ( ! lynbro_login_guard_option( 'limit_attempts' ) ) {
		return;
	}

	$ip_max     = (int) lynbro_login_guard_option( 'ip_max' );
	$ip_window  = (int) lynbro_login_guard_option( 'ip_window_minutes' );
	$user_max   = (int) lynbro_login_guard_option( 'user_max' );
	$user_window = (int) lynbro_login_guard_option( 'user_window_minutes' );

	if ( '' !== $ip ) {
		$count = lynbro_login_guard_count_failures_by_ip( $ip, $ip_window );
		if ( $count >= $ip_max ) {
			$minutes = lynbro_login_guard_block(
				'ip',
				$ip,
				sprintf(
					/* translators: 1: number of failed attempts, 2: number of minutes. */
					__( '%1$d failed sign-ins from this address within %2$d minutes.', 'lynbro-login-guard' ),
					$count,
					$ip_window
				)
			);
			lynbro_login_guard_log(
				array(
					'event'       => 'locked',
					'outcome'     => 'locked',
					'ip'          => $ip,
					'username'    => $username,
					'reason_code' => 'ip_rate',
					'reason'      => sprintf(
						/* translators: 1: number of failed attempts, 2: window in minutes, 3: lockout length in minutes. */
						__( '%1$d failed sign-ins from this address in %2$d minutes, so it is held out for %3$d minutes.', 'lynbro-login-guard' ),
						$count,
						$ip_window,
						$minutes
					),
					'detail'      => $ip,
				)
			);
		}
	}

	if ( '' !== $username ) {
		$count = lynbro_login_guard_count_failures_by_user( $username, $user_window );
		if ( $count >= $user_max ) {
			$minutes = lynbro_login_guard_block(
				'user',
				$username,
				sprintf(
					/* translators: 1: number of failed attempts, 2: number of minutes. */
					__( '%1$d failed sign-ins for this username within %2$d minutes, from any address.', 'lynbro-login-guard' ),
					$count,
					$user_window
				)
			);
			lynbro_login_guard_log(
				array(
					'event'       => 'locked',
					'outcome'     => 'locked',
					'ip'          => $ip,
					'username'    => $username,
					'reason_code' => 'user_rate',
					'reason'      => sprintf(
						/* translators: 1: number of failed attempts, 2: window in minutes, 3: lockout length in minutes. */
						__( '%1$d failed sign-ins for this username in %2$d minutes, so it is held out for %3$d minutes.', 'lynbro-login-guard' ),
						$count,
						$user_window,
						$minutes
					),
					'detail'      => $username,
				)
			);
		}
	}
}
add_action( 'wp_login_failed', 'lynbro_login_guard_on_failed_login', 10, 2 );

/**
 * A sign-in succeeded. Clear the counters this person built up getting it right.
 *
 * @param string  $login Username.
 * @param WP_User $user  The user.
 * @return void
 */
function lynbro_login_guard_on_login( $login, $user = null ) {
	$ip = lynbro_login_guard_client_ip();

	lynbro_login_guard_log(
		array(
			'event'       => 'success',
			'outcome'     => 'allowed',
			'ip'          => $ip,
			'username'    => (string) $login,
			'user_id'     => $user instanceof WP_User ? (int) $user->ID : 0,
			'reason_code' => 'signed_in',
			'reason'      => __( 'Signed in successfully.', 'lynbro-login-guard' ),
		)
	);

	// A person who typed their password wrong twice and then got it right is not
	// an attacker, and should not be one failure away from a lockout tomorrow.
	if ( '' !== $ip ) {
		lynbro_login_guard_clear_failures_for_ip( $ip );
	}
	lynbro_login_guard_clear_failures_for_user( (string) $login );
}
add_action( 'wp_login', 'lynbro_login_guard_on_login', 10, 2 );

/**
 * How close is this request to a lockout? Used by the overview and by the
 * Anti-Spam bridge.
 *
 * @param string $ip Address to report on. Defaults to the current client.
 * @return array{failures:int,max:int,window:int,locked:bool,minutes:int}
 */
function lynbro_login_guard_pressure( $ip = null ) {
	$ip     = null === $ip ? lynbro_login_guard_client_ip() : (string) $ip;
	$window = (int) lynbro_login_guard_option( 'ip_window_minutes' );
	$block  = lynbro_login_guard_block_for( 'ip', $ip );

	return array(
		'failures' => lynbro_login_guard_count_failures_by_ip( $ip, $window ),
		'max'      => (int) lynbro_login_guard_option( 'ip_max' ),
		'window'   => $window,
		'locked'   => (bool) $block,
		'minutes'  => $block ? lynbro_login_guard_block_minutes_left( $block ) : 0,
	);
}
