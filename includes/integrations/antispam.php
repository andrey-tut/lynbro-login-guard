<?php
/**
 * Working alongside Lynbro Anti-Spam instead of on top of it.
 *
 * Anti-Spam already guards wp-login.php: it scores the submission — hidden
 * field, form token, timing, repeats, volume — and refuses or holds it. This
 * plugin scores nothing about a submission and is not going to start. What it
 * knows is different in kind: how many passwords this address has got wrong
 * lately, and whether it is currently held out.
 *
 * So the two are wired the obvious way round. Anti-Spam stays the one engine
 * that judges submissions; Login Guard hands it one more piece of evidence, as
 * a check like any other, and Anti-Spam's log gets the same sentence ours does.
 * Neither refuses on the other's behalf and neither counts the same event twice.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Is Anti-Spam here, and is it guarding the sign-in form?
 *
 * @return bool
 */
function lynbro_login_guard_antispam_present() {
	return function_exists( 'lynbro_antispam_evaluate' )
		&& function_exists( 'lynbro_antispam_option' )
		&& function_exists( 'lynbro_antispam_reason' );
}

/**
 * Is it actually switched on for the sign-in form?
 *
 * @return bool
 */
function lynbro_login_guard_antispam_guards_login() {
	return lynbro_login_guard_antispam_present() && (bool) lynbro_antispam_option( 'protect_login' );
}

/**
 * Add our evidence to the Anti-Spam engine.
 *
 * @param array<int,callable> $checks Existing checks.
 * @return array<int,callable>
 */
function lynbro_login_guard_register_antispam_check( $checks ) {
	$checks[] = 'lynbro_login_guard_antispam_check';
	return $checks;
}
add_filter( 'lynbro_antispam_checks', 'lynbro_login_guard_register_antispam_check' );

/**
 * What this address has been doing at the sign-in form lately.
 *
 * Only ever adds points, never removes any, and only for sign-in submissions —
 * a customer filling in a contact form is not being judged on somebody else's
 * failed passwords.
 *
 * @param array<string,mixed> $context Anti-Spam's normalised submission context.
 * @return array<string,mixed>|null A reason, or null when there is nothing to say.
 */
function lynbro_login_guard_antispam_check( $context ) {
	if ( lynbro_login_guard_disabled() || ! lynbro_login_guard_option( 'limit_attempts' ) ) {
		return null;
	}
	$source = isset( $context['source'] ) ? (string) $context['source'] : '';
	if ( ! in_array( $source, array( 'wp-login', 'wp-lostpassword', 'woo-login' ), true ) ) {
		return null;
	}

	$ip = isset( $context['ip'] ) ? (string) $context['ip'] : '';
	if ( '' === $ip || lynbro_login_guard_ip_is_trusted( $ip ) ) {
		return null;
	}

	$pressure = lynbro_login_guard_pressure( $ip );

	if ( $pressure['locked'] ) {
		return lynbro_antispam_reason(
			'lynbro_login_guard_locked',
			__( 'This address is currently held out by Login Guard for too many failed sign-ins.', 'lynbro-login-guard' ),
			10,
			$ip
		);
	}
	if ( $pressure['failures'] >= 3 ) {
		return lynbro_antispam_reason(
			'lynbro_login_guard_failures',
			sprintf(
				/* translators: 1: number of failed sign-ins, 2: window in minutes. */
				__( '%1$d failed sign-ins from this address in the last %2$d minutes.', 'lynbro-login-guard' ),
				$pressure['failures'],
				$pressure['window']
			),
			min( 6, $pressure['failures'] ),
			$ip
		);
	}
	return null;
}

/**
 * One sentence for the overview screen, saying who is doing what.
 *
 * @return string
 */
function lynbro_login_guard_antispam_note() {
	if ( ! lynbro_login_guard_antispam_present() ) {
		return '';
	}
	if ( lynbro_login_guard_antispam_guards_login() ) {
		return __( 'Lynbro Anti-Spam is active and is scoring what gets posted to the sign-in form. Login Guard does not repeat that work: it handles the address, the attempt limits and two-factor, and passes Anti-Spam what it knows about failed sign-ins from each address.', 'lynbro-login-guard' );
	}
	return __( 'Lynbro Anti-Spam is installed but is not set to guard the sign-in form. Switching that on in its settings adds hidden-field and timing checks to what Login Guard already does.', 'lynbro-login-guard' );
}
