<?php
/**
 * Client address handling.
 *
 * The address decides who gets rate limited and who is trusted, so where it
 * comes from matters more here than almost anywhere else in the plugin. It is
 * read from REMOTE_ADDR and nowhere else by default: X-Forwarded-For is set by
 * whoever is talking to us, and trusting it by default would let one header
 * defeat every limit below.
 *
 * Behind Cloudflare or a reverse proxy, though, REMOTE_ADDR is the proxy, so
 * every visitor shares one address and one bot can lock the whole world out.
 * The owner can say so in the settings, and a forwarded header is then read
 * only when the request really arrived from that proxy — never on its word.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * The address this request came from.
 *
 * @return string
 */
function lynbro_login_guard_client_ip() {
	$remote = lynbro_login_guard_remote_addr();
	$ip     = lynbro_login_guard_forwarded_ip( $remote );

	/**
	 * Filter the client address.
	 *
	 * The settings already cover Cloudflare and a trusted proxy. Anything more
	 * unusual can return the real visitor address here — reading only the
	 * header its own proxy sets, not the first one it finds.
	 *
	 * @param string $ip     The address the plugin settled on.
	 * @param string $remote Address read from REMOTE_ADDR.
	 */
	$ip = (string) apply_filters( 'lynbro_login_guard_client_ip', $ip, $remote );

	return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
}

/**
 * The address of whatever opened the connection to this server.
 *
 * @return string
 */
function lynbro_login_guard_remote_addr() {
	$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
	return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
}

/**
 * Cloudflare's published edge ranges (cloudflare.com/ips, checked 2026-11-05).
 *
 * Shipped with the plugin rather than fetched, so nothing is downloaded and a
 * site that cannot reach Cloudflare still knows them.
 *
 * @return string[]
 */
function lynbro_login_guard_cloudflare_ranges() {
	$ranges = array(
		'173.245.48.0/20',
		'103.21.244.0/22',
		'103.22.200.0/22',
		'103.31.4.0/22',
		'141.101.64.0/18',
		'108.162.192.0/18',
		'190.93.240.0/20',
		'188.114.96.0/20',
		'197.234.240.0/22',
		'198.41.128.0/17',
		'162.158.0.0/15',
		'104.16.0.0/13',
		'104.24.0.0/14',
		'172.64.0.0/13',
		'131.0.72.0/22',
		'2400:cb00::/32',
		'2606:4700::/32',
		'2803:f800::/32',
		'2405:b500::/32',
		'2405:8100::/32',
		'2a06:98c0::/29',
		'2c0f:f248::/32',
	);

	/**
	 * Filter the Cloudflare ranges, should Cloudflare add one before we do.
	 *
	 * @param string[] $ranges CIDR ranges.
	 */
	return (array) apply_filters( 'lynbro_login_guard_cloudflare_ranges', $ranges );
}

/**
 * Is this a Cloudflare edge address?
 *
 * @param string $ip Address to test.
 * @return bool
 */
function lynbro_login_guard_ip_is_cloudflare( $ip ) {
	return '' !== $ip && '' !== lynbro_login_guard_ip_in_list( $ip, lynbro_login_guard_cloudflare_ranges() );
}

/**
 * Is this a private, loopback or link-local address — the kind a proxy on the
 * same machine or network has?
 *
 * @param string $ip Address to test.
 * @return bool
 */
function lynbro_login_guard_ip_is_private( $ip ) {
	if ( '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
		return false;
	}
	return ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
}

/**
 * The server variable a forwarded-address header arrives in.
 *
 * @param string $header Header name as the owner typed it, e.g. X-Forwarded-For.
 * @return string
 */
function lynbro_login_guard_header_key( $header ) {
	return 'HTTP_' . strtoupper( str_replace( '-', '_', (string) $header ) );
}

/**
 * The visitor's address, as the configured proxy reports it.
 *
 * A forwarded header is believed only when the connection came from the proxy
 * that sets it. From anywhere else it is somebody's claim, and REMOTE_ADDR wins.
 *
 * @param string $remote Address read from REMOTE_ADDR.
 * @return string
 */
function lynbro_login_guard_forwarded_ip( $remote ) {
	$source = (string) lynbro_login_guard_option( 'ip_source', 'remote' );

	if ( 'cloudflare' === $source ) {
		if ( ! lynbro_login_guard_ip_is_cloudflare( $remote ) || ! isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) {
			return $remote;
		}
		$ip = trim( sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) );
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : $remote;
	}

	if ( 'proxy' === $source ) {
		$proxies = lynbro_login_guard_list( 'trusted_proxies' );
		$key     = lynbro_login_guard_header_key( lynbro_login_guard_option( 'proxy_header', 'X-Forwarded-For' ) );
		if ( '' === lynbro_login_guard_ip_in_list( $remote, $proxies ) || empty( $_SERVER[ $key ] ) ) {
			return $remote;
		}
		$value = sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) );
		// X-Forwarded-For grows to the right as it passes each hop. The client is
		// the right-most entry that is not one of our own proxies — anything to
		// the left of it was written by the client and proves nothing.
		$hops = array_reverse( array_map( 'trim', explode( ',', $value ) ) );
		foreach ( $hops as $hop ) {
			if ( ! filter_var( $hop, FILTER_VALIDATE_IP ) ) {
				return $remote;
			}
			if ( '' === lynbro_login_guard_ip_in_list( $hop, $proxies ) ) {
				return $hop;
			}
		}
	}

	return $remote;
}

/**
 * Is REMOTE_ADDR telling us about a proxy the settings do not know about yet?
 *
 * @return string 'cloudflare', 'private' or '' when nothing looks wrong.
 */
function lynbro_login_guard_proxy_hint() {
	if ( 'remote' !== (string) lynbro_login_guard_option( 'ip_source', 'remote' ) ) {
		return '';
	}
	$remote = lynbro_login_guard_remote_addr();
	if ( lynbro_login_guard_ip_is_cloudflare( $remote ) ) {
		return 'cloudflare';
	}
	return lynbro_login_guard_ip_is_private( $remote ) ? 'private' : '';
}

/**
 * Does an address fall inside a list entry?
 *
 * An entry is either a bare address or CIDR notation. Both IPv4 and IPv6 are
 * understood; a v4 address never matches a v6 range or the other way round.
 *
 * @param string $ip    Address to test.
 * @param string $entry List entry: an address or a CIDR range.
 * @return bool
 */
function lynbro_login_guard_ip_matches( $ip, $entry ) {
	$ip    = trim( (string) $ip );
	$entry = trim( (string) $entry );
	if ( '' === $ip || '' === $entry ) {
		return false;
	}
	if ( false === strpos( $entry, '/' ) ) {
		return 0 === strcasecmp( $ip, $entry );
	}

	list( $subnet, $bits ) = array_pad( explode( '/', $entry, 2 ), 2, '' );
	$subnet = trim( $subnet );
	if ( ! is_numeric( $bits ) ) {
		return false;
	}
	$bits = (int) $bits;

	$ip_packed     = @inet_pton( $ip );     // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a malformed entry is a user typo, not an error worth raising.
	$subnet_packed = @inet_pton( $subnet ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- same.
	if ( false === $ip_packed || false === $subnet_packed ) {
		return false;
	}
	if ( strlen( $ip_packed ) !== strlen( $subnet_packed ) ) {
		return false; // Different families never match.
	}
	$max_bits = strlen( $ip_packed ) * 8;
	if ( $bits < 0 || $bits > $max_bits ) {
		return false;
	}
	if ( 0 === $bits ) {
		return true;
	}

	$whole_bytes = intdiv( $bits, 8 );
	$rest_bits   = $bits % 8;

	if ( $whole_bytes > 0 && 0 !== strncmp( $ip_packed, $subnet_packed, $whole_bytes ) ) {
		return false;
	}
	if ( 0 === $rest_bits ) {
		return true;
	}
	$mask = ~( ( 1 << ( 8 - $rest_bits ) ) - 1 ) & 0xFF;
	return ( ord( $ip_packed[ $whole_bytes ] ) & $mask ) === ( ord( $subnet_packed[ $whole_bytes ] ) & $mask );
}

/**
 * Is this address on one of the plugin's lists?
 *
 * @param string   $ip      Address to test.
 * @param string[] $entries List entries.
 * @return string The entry that matched, or an empty string.
 */
function lynbro_login_guard_ip_in_list( $ip, $entries ) {
	foreach ( (array) $entries as $entry ) {
		if ( lynbro_login_guard_ip_matches( $ip, $entry ) ) {
			return (string) $entry;
		}
	}
	return '';
}

/**
 * Is this address one the owner has told us to always let through?
 *
 * @param string $ip Address to test. Defaults to the current client.
 * @return bool
 */
function lynbro_login_guard_ip_is_trusted( $ip = null ) {
	$ip = null === $ip ? lynbro_login_guard_client_ip() : (string) $ip;
	if ( '' === $ip ) {
		return false;
	}
	return '' !== lynbro_login_guard_ip_in_list( $ip, lynbro_login_guard_list( 'ip_allowlist' ) );
}
