<?php
/**
 * Restricting sign-in by country, using only what this server already knows.
 *
 * There is no bundled address database and no lookup service. Either the stack
 * in front of WordPress has already worked out the country — Cloudflare, a CDN,
 * mod_geoip, a host that sets its own header — or this plugin does not know it
 * and says so on the settings screen instead of quietly doing nothing.
 *
 * ASN filtering is deliberately absent. Mapping an address to a network needs a
 * routing table that changes daily, which means a feed, which means either an
 * external service on every sign-in or a stale file pretending to be current.
 * Neither is honest, so neither is here. The address and range lists cover the
 * case people actually reach for ASN to solve: "only from our office".
 *
 * The important limitation, stated plainly wherever this is switched on: a
 * header is only trustworthy if something in front of WordPress sets it and
 * strips whatever the client sent. On a site that is not behind such a thing,
 * anyone can claim any country. That makes this useful for keeping unwanted
 * traffic out of a site that is behind a CDN, and useless as the only lock on
 * one that is not.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * The headers that carry a country code, in the order they are trusted.
 *
 * @return array<string,string> Server key => human name.
 */
function lynbro_login_guard_country_headers() {
	return array(
		'HTTP_CF_IPCOUNTRY'      => 'Cloudflare',
		'GEOIP_COUNTRY_CODE'     => 'mod_geoip',
		'HTTP_X_COUNTRY_CODE'    => 'X-Country-Code',
		'HTTP_X_GEOIP_COUNTRY'   => 'X-GeoIP-Country',
		'HTTP_CLOUDFRONT_VIEWER_COUNTRY' => 'CloudFront',
	);
}

/**
 * Which country signal, if any, this server is actually providing.
 *
 * @return array{key:string,name:string,value:string} Empty key when there is none.
 */
function lynbro_login_guard_country_signal() {
	$source = (string) lynbro_login_guard_option( 'country_source' );
	$custom = (string) lynbro_login_guard_option( 'country_header' );

	$candidates = lynbro_login_guard_country_headers();
	if ( 'cf' === $source ) {
		$candidates = array( 'HTTP_CF_IPCOUNTRY' => 'Cloudflare' );
	} elseif ( 'geoip' === $source ) {
		$candidates = array( 'GEOIP_COUNTRY_CODE' => 'mod_geoip' );
	} elseif ( 'header' === $source && '' !== $custom ) {
		$candidates = array( $custom => $custom );
	}

	foreach ( $candidates as $key => $name ) {
		if ( empty( $_SERVER[ $key ] ) ) {
			continue;
		}
		$value = strtoupper( sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) ) );
		$value = (string) preg_replace( '/[^A-Z]/', '', $value );
		if ( 2 === strlen( $value ) ) {
			return array( 'key' => (string) $key, 'name' => (string) $name, 'value' => $value );
		}
	}
	return array( 'key' => '', 'name' => '', 'value' => '' );
}

/**
 * The country this request appears to come from, or an empty string.
 *
 * @return string Two-letter code.
 */
function lynbro_login_guard_country() {
	$signal = lynbro_login_guard_country_signal();

	/**
	 * Filter the country code for this request.
	 *
	 * Sites with their own lookup — a local MaxMind reader, a host API — return
	 * a two-letter code here and the built-in header reading is bypassed.
	 *
	 * @param string $code Two-letter country code, or an empty string.
	 */
	$code = (string) apply_filters( 'lynbro_login_guard_country', $signal['value'] );
	$code = strtoupper( (string) preg_replace( '/[^A-Za-z]/', '', $code ) );

	return 2 === strlen( $code ) ? $code : '';
}

/**
 * Is the country gate switched on and able to work?
 *
 * @return bool
 */
function lynbro_login_guard_country_gate_active() {
	if ( 'off' === lynbro_login_guard_option( 'country_mode' ) ) {
		return false;
	}
	if ( array() === lynbro_login_guard_list( 'country_list' ) ) {
		return false;
	}
	return '' !== lynbro_login_guard_country();
}

/**
 * Should this request be refused on country grounds?
 *
 * A request whose country cannot be determined is always let through. Refusing
 * on missing information would mean that the day the CDN stops sending the
 * header, nobody can sign in — including the person who would have to fix it.
 *
 * @return string Empty when allowed, otherwise the sentence explaining the refusal.
 */
function lynbro_login_guard_country_refusal() {
	$mode = (string) lynbro_login_guard_option( 'country_mode' );
	if ( 'off' === $mode ) {
		return '';
	}
	$list = array_map( 'strtoupper', lynbro_login_guard_list( 'country_list' ) );
	if ( ! $list ) {
		return '';
	}
	$code = lynbro_login_guard_country();
	if ( '' === $code ) {
		return '';
	}

	$listed = in_array( $code, $list, true );

	if ( 'allow' === $mode && ! $listed ) {
		return sprintf(
			/* translators: %s: two-letter country code. */
			__( 'Sign-in is limited to the countries you listed, and this request looks like it came from %s.', 'lynbro-login-guard' ),
			$code
		);
	}
	if ( 'deny' === $mode && $listed ) {
		return sprintf(
			/* translators: %s: two-letter country code. */
			__( 'You asked for sign-ins from %s to be refused.', 'lynbro-login-guard' ),
			$code
		);
	}
	return '';
}
