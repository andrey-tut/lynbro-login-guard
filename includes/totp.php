<?php
/**
 * Time-based one-time passwords, as defined by RFC 6238.
 *
 * Written out here rather than pulled in as a dependency because the whole
 * algorithm is forty lines and a dependency would be forty lines plus an
 * autoloader plus something else to keep current. Nothing in this file talks to
 * anything outside the process: a code is a hash of a shared secret and the
 * clock, and both ends work it out independently.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

define( 'LYNBRO_LOGIN_GUARD_TOTP_STEP', 30 );
define( 'LYNBRO_LOGIN_GUARD_TOTP_DIGITS', 6 );

/**
 * The RFC 4648 base32 alphabet, which is what authenticator apps read.
 *
 * @return string
 */
function lynbro_login_guard_base32_alphabet() {
	return 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
}

/**
 * Encode raw bytes as base32.
 *
 * @param string $bytes Raw binary.
 * @return string Base32, unpadded.
 */
function lynbro_login_guard_base32_encode( $bytes ) {
	$alphabet = lynbro_login_guard_base32_alphabet();
	$bits     = '';
	$length   = strlen( (string) $bytes );
	for ( $i = 0; $i < $length; $i++ ) {
		$bits .= str_pad( decbin( ord( $bytes[ $i ] ) ), 8, '0', STR_PAD_LEFT );
	}
	if ( '' === $bits ) {
		return ''; // Before PHP 8.2, str_split( '' ) is array( '' ), which would encode to "A".
	}
	$out    = '';
	$chunks = str_split( $bits, 5 );
	foreach ( $chunks as $chunk ) {
		$out .= $alphabet[ bindec( str_pad( $chunk, 5, '0', STR_PAD_RIGHT ) ) ];
	}
	return $out;
}

/**
 * Decode base32 back to raw bytes.
 *
 * Whitespace and padding are ignored, and lower case is accepted, because
 * people type these in by hand from a printout.
 *
 * @param string $encoded Base32 text.
 * @return string Raw binary, or an empty string when the input is not base32.
 */
function lynbro_login_guard_base32_decode( $encoded ) {
	$alphabet = lynbro_login_guard_base32_alphabet();
	$encoded  = strtoupper( (string) preg_replace( '/[\s=]+/', '', (string) $encoded ) );
	if ( '' === $encoded ) {
		return '';
	}
	$bits   = '';
	$length = strlen( $encoded );
	for ( $i = 0; $i < $length; $i++ ) {
		$position = strpos( $alphabet, $encoded[ $i ] );
		if ( false === $position ) {
			return '';
		}
		$bits .= str_pad( decbin( $position ), 5, '0', STR_PAD_LEFT );
	}
	$out    = '';
	$chunks = str_split( $bits, 8 );
	foreach ( $chunks as $chunk ) {
		if ( 8 === strlen( $chunk ) ) {
			$out .= chr( bindec( $chunk ) );
		}
	}
	return $out;
}

/**
 * A fresh shared secret, as base32.
 *
 * Twenty bytes is what RFC 4226 recommends for HMAC-SHA1 and what every
 * authenticator app expects.
 *
 * @return string
 */
function lynbro_login_guard_totp_new_secret() {
	return lynbro_login_guard_base32_encode( random_bytes( 20 ) );
}

/**
 * The code for one time step.
 *
 * @param string $secret_base32 Shared secret.
 * @param int    $step          Counter: unix time divided by the step length.
 * @return string Six digits, zero-padded.
 */
function lynbro_login_guard_totp_at( $secret_base32, $step ) {
	$key = lynbro_login_guard_base32_decode( $secret_base32 );
	if ( '' === $key ) {
		return '';
	}
	// The counter is a 64-bit big-endian integer. pack('J') would do it in one
	// go but is not available everywhere we support, so it is built by hand.
	$counter = '';
	$step    = (int) $step;
	for ( $i = 7; $i >= 0; $i-- ) {
		$counter = chr( $step & 0xFF ) . $counter;
		$step    = $step >> 8;
	}

	$hash   = hash_hmac( 'sha1', $counter, $key, true );
	$offset = ord( $hash[ strlen( $hash ) - 1 ] ) & 0x0F;
	$binary = ( ( ord( $hash[ $offset ] ) & 0x7F ) << 24 )
		| ( ( ord( $hash[ $offset + 1 ] ) & 0xFF ) << 16 )
		| ( ( ord( $hash[ $offset + 2 ] ) & 0xFF ) << 8 )
		| ( ord( $hash[ $offset + 3 ] ) & 0xFF );

	$code = $binary % ( 10 ** LYNBRO_LOGIN_GUARD_TOTP_DIGITS );
	return str_pad( (string) $code, LYNBRO_LOGIN_GUARD_TOTP_DIGITS, '0', STR_PAD_LEFT );
}

/**
 * The time step a timestamp falls in.
 *
 * @param int|null $timestamp Unix time. Defaults to now.
 * @return int
 */
function lynbro_login_guard_totp_step( $timestamp = null ) {
	$timestamp = null === $timestamp ? time() : (int) $timestamp;
	return (int) floor( $timestamp / LYNBRO_LOGIN_GUARD_TOTP_STEP );
}

/**
 * Check a code, and say which step it belonged to.
 *
 * The step is returned rather than a plain yes, because the caller has to
 * remember it: a code stays valid for thirty seconds, and without recording
 * the step that was accepted, somebody watching the wire could send the same
 * six digits again inside the window.
 *
 * The comparison is constant-time. Six digits is a small enough space that a
 * timing oracle is worth denying even though the window is short.
 *
 * @param string   $secret_base32 Shared secret.
 * @param string   $code          The digits the person typed.
 * @param int      $window        How many steps either side to accept.
 * @param int|null $timestamp     Unix time. Defaults to now.
 * @return int The step that matched, or 0 when nothing did.
 */
function lynbro_login_guard_totp_verify( $secret_base32, $code, $window = 1, $timestamp = null ) {
	$code = (string) preg_replace( '/\D/', '', (string) $code );
	if ( LYNBRO_LOGIN_GUARD_TOTP_DIGITS !== strlen( $code ) ) {
		return 0;
	}
	$window = max( 0, min( 10, (int) $window ) );
	$now    = lynbro_login_guard_totp_step( $timestamp );

	for ( $offset = -$window; $offset <= $window; $offset++ ) {
		$step     = $now + $offset;
		$expected = lynbro_login_guard_totp_at( $secret_base32, $step );
		if ( '' !== $expected && hash_equals( $expected, $code ) ) {
			return $step;
		}
	}
	return 0;
}

/**
 * The otpauth:// address an authenticator app reads out of a QR code.
 *
 * @param string $secret_base32 Shared secret.
 * @param string $account       Usually the username.
 * @param string $issuer        Usually the site name.
 * @return string
 */
function lynbro_login_guard_totp_uri( $secret_base32, $account, $issuer ) {
	$issuer  = trim( (string) $issuer );
	$account = trim( (string) $account );
	$label   = rawurlencode( $issuer ) . ':' . rawurlencode( $account );

	$query = array(
		'secret'    => $secret_base32,
		'issuer'    => $issuer,
		'algorithm' => 'SHA1',
		'digits'    => (string) LYNBRO_LOGIN_GUARD_TOTP_DIGITS,
		'period'    => (string) LYNBRO_LOGIN_GUARD_TOTP_STEP,
	);
	$parts = array();
	foreach ( $query as $key => $value ) {
		$parts[] = $key . '=' . rawurlencode( (string) $value );
	}
	return 'otpauth://totp/' . $label . '?' . implode( '&', $parts );
}

/**
 * Break a secret into groups of four, the way it is printed for typing in.
 *
 * @param string $secret_base32 Shared secret.
 * @return string
 */
function lynbro_login_guard_totp_readable( $secret_base32 ) {
	return trim( chunk_split( (string) $secret_base32, 4, ' ' ) );
}
