<?php
/**
 * Moving over from Limit Login Attempts.
 *
 * Two plugins share this name and the same storage: the original Limit Login
 * Attempts (last updated in 2023, still on a couple of hundred thousand sites)
 * and its successor Limit Login Attempts Reloaded. Both keep their settings in
 * separate `limit_login_*` options — durations in seconds — and their lockouts
 * as an array of address => the Unix time the lockout ends.
 *
 * What we carry over: the attempt limit and its window, the lockout length and
 * the longer one for repeat offenders, the allow and deny lists of addresses
 * (ranges written a-b become CIDR blocks), the refused usernames, a Cloudflare
 * address source, and every lockout still running, with its own end time.
 *
 * What we cannot carry over is said plainly on the screen: allowed usernames
 * (there is no such list here — an allowed address does the same job without
 * trusting a name anybody can type), "believe X-Forwarded-For from anyone"
 * (here it is believed only from a proxy the owner names), and rules kept in
 * the Reloaded cloud service, which this site cannot read.
 *
 * Nothing of theirs is changed or deleted. While both run, one failed sign-in
 * is counted by each, so the overview says so until the owner deactivates it.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Set once the owner has copied the settings over or said not to offer it.
 */
define( 'LYNBRO_LOGIN_GUARD_LLA_DONE_OPTION', 'lynbro_login_guard_lla_done' );

/**
 * The plugin files either version is activated by, with the name to show.
 *
 * @return array<string,string>
 */
function lynbro_login_guard_lla_plugins() {
	return array(
		'limit-login-attempts-reloaded/limit-login-attempts-reloaded.php' => 'Limit Login Attempts Reloaded',
		'limit-login-attempts/limit-login-attempts.php'                   => 'Limit Login Attempts',
	);
}

/**
 * The name of the Limit Login Attempts plugin that is switched on, if one is.
 *
 * @return string Plugin name, or an empty string.
 */
function lynbro_login_guard_lla_active() {
	$site    = (array) get_option( 'active_plugins', array() );
	$network = ( function_exists( 'is_multisite' ) && is_multisite() ) ? (array) get_site_option( 'active_sitewide_plugins', array() ) : array();
	foreach ( lynbro_login_guard_lla_plugins() as $file => $name ) {
		if ( in_array( $file, $site, true ) || isset( $network[ $file ] ) ) {
			return $name;
		}
	}
	return '';
}

/**
 * One Limit Login Attempts setting, from the site or, on a network, the network.
 *
 * Reloaded keeps its settings on the network when it is network-activated; the
 * original only ever used the site's own options.
 *
 * @param string $name Setting name without the limit_login_ prefix.
 * @return mixed Null when it was never stored.
 */
function lynbro_login_guard_lla_get( $name ) {
	$value = get_option( 'limit_login_' . $name, null );
	if ( null === $value && function_exists( 'is_multisite' ) && is_multisite() ) {
		$value = get_site_option( 'limit_login_' . $name, null );
	}
	return $value;
}

/**
 * Is Limit Login Attempts here: switched on, or did it ever store anything?
 *
 * Neither version saves its limits until the owner presses Save on its screen,
 * so a site that ran it on defaults has only its bookkeeping options — those
 * count too, and the defaults are what gets copied.
 *
 * @return bool
 */
function lynbro_login_guard_lla_found() {
	if ( '' !== lynbro_login_guard_lla_active() ) {
		return true;
	}
	foreach ( array( 'allowed_retries', 'lockout_duration', 'whitelist', 'blacklist', 'blacklist_usernames', 'lockouts', 'plugin_version', 'activation_timestamp' ) as $name ) {
		if ( null !== lynbro_login_guard_lla_get( $name ) ) {
			return true;
		}
	}
	return false;
}

/**
 * Is it the Reloaded version (rather than the original)?
 *
 * @return bool
 */
function lynbro_login_guard_lla_is_reloaded() {
	if ( 'Limit Login Attempts Reloaded' === lynbro_login_guard_lla_active() ) {
		return true;
	}
	return null !== lynbro_login_guard_lla_get( 'plugin_version' ) || null !== lynbro_login_guard_lla_get( 'activation_timestamp' );
}

/**
 * A limit as Limit Login Attempts applies it: the saved value, or its default.
 *
 * The defaults are the same in both versions except the window, which
 * Reloaded doubled to 24 hours.
 *
 * @param string $name Setting name without the limit_login_ prefix.
 * @return int
 */
function lynbro_login_guard_lla_number( $name ) {
	$defaults = array(
		'allowed_retries'  => 4,
		'lockout_duration' => 1200,
		'valid_duration'   => lynbro_login_guard_lla_is_reloaded() ? 86400 : 43200,
		'long_duration'    => 86400,
	);
	$value = (int) lynbro_login_guard_lla_get( $name );
	return $value > 0 ? $value : $defaults[ $name ];
}

/**
 * Should the overview offer to copy the settings?
 *
 * @return bool
 */
function lynbro_login_guard_lla_offer() {
	return lynbro_login_guard_lla_found() && ! get_option( LYNBRO_LOGIN_GUARD_LLA_DONE_OPTION );
}

/**
 * A stored list, whatever shape it was saved in.
 *
 * Reloaded saves arrays; hand-edited or very old installs have been seen with
 * one entry per line or comma separated.
 *
 * @param mixed $value Stored value.
 * @return string[]
 */
function lynbro_login_guard_lla_list( $value ) {
	if ( is_string( $value ) ) {
		$value = preg_split( '/[\s,]+/', $value );
	}
	$out = array();
	foreach ( (array) $value as $entry ) {
		$entry = trim( (string) $entry );
		if ( '' !== $entry ) {
			$out[] = $entry;
		}
	}
	return array_values( array_unique( $out ) );
}

/**
 * The smallest set of CIDR blocks covering an IPv4 range.
 *
 * @param string $from First address.
 * @param string $to   Last address.
 * @param int    $cap  Give up past this many blocks (a typo can span the internet).
 * @return string[] Empty when the range is not two IPv4 addresses in order.
 */
function lynbro_login_guard_ipv4_range_to_cidrs( $from, $to, $cap = 32 ) {
	if ( ! filter_var( $from, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) || ! filter_var( $to, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
		return array();
	}
	$start = (int) sprintf( '%u', ip2long( $from ) );
	$end   = (int) sprintf( '%u', ip2long( $to ) );
	if ( $start > $end ) {
		return array();
	}
	$out = array();
	while ( $start <= $end ) {
		// The largest block that starts here and does not run past the end.
		$bits = 32;
		while ( $bits > 0 ) {
			$size = 1 << ( 32 - ( $bits - 1 ) );
			if ( 0 !== $start % $size || $start + $size - 1 > $end ) {
				break;
			}
			--$bits;
		}
		$out[] = long2ip( $start ) . '/' . $bits;
		if ( count( $out ) > $cap ) {
			return array();
		}
		$start += 1 << ( 32 - $bits );
	}
	return $out;
}

/**
 * Turn Limit Login Attempts list entries into ours.
 *
 * Single addresses and CIDR blocks are kept as they are; an a-b range becomes
 * the CIDR blocks that cover exactly it.
 *
 * @param string[] $entries Their entries.
 * @return array{entries:string[],skipped:string[]}
 */
function lynbro_login_guard_lla_ip_entries( $entries ) {
	$out     = array();
	$skipped = array();
	foreach ( $entries as $entry ) {
		if ( false !== strpos( $entry, '-' ) ) {
			list( $from, $to ) = array_map( 'trim', array_pad( explode( '-', $entry, 2 ), 2, '' ) );
			$blocks            = lynbro_login_guard_ipv4_range_to_cidrs( $from, $to );
			if ( $blocks ) {
				$out = array_merge( $out, $blocks );
			} else {
				$skipped[] = $entry;
			}
			continue;
		}
		if ( filter_var( $entry, FILTER_VALIDATE_IP ) ) {
			$out[] = $entry;
			continue;
		}
		$parts = explode( '/', $entry, 2 );
		if ( 2 === count( $parts ) && filter_var( $parts[0], FILTER_VALIDATE_IP ) && ctype_digit( $parts[1] ) ) {
			$out[] = $entry;
			continue;
		}
		$skipped[] = $entry;
	}
	return array(
		'entries' => array_values( array_unique( $out ) ),
		'skipped' => $skipped,
	);
}

/**
 * Keep a number inside a range.
 *
 * @param mixed $value Value.
 * @param int   $min   Lowest.
 * @param int   $max   Highest.
 * @return int
 */
function lynbro_login_guard_lla_clamp( $value, $min, $max ) {
	return max( $min, min( $max, (int) $value ) );
}

/**
 * Is a lockout key one visitor's address (rather than a hash or a network)?
 *
 * Reloaded keys IPv6 lockouts by the /64 network — the address with its last
 * 64 bits cleared — so one lockout covers a whole home connection. Login
 * Guard holds out exact addresses, so such a key would never match the
 * visitor; it is left to end on its own instead of being carried over wrong.
 *
 * @param string $key Lockout key.
 * @return bool
 */
function lynbro_login_guard_lla_lockout_is_address( $key ) {
	if ( filter_var( $key, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
		return true;
	}
	if ( ! filter_var( $key, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
		return false;
	}
	$packed = inet_pton( $key );
	return false !== $packed && str_repeat( "\0", 8 ) !== substr( $packed, 8 );
}

/**
 * Everything an import would do, without doing it.
 *
 * The overview shows this before the button, and the import applies exactly
 * this — what the owner reads is what happens.
 *
 * @return array{settings:array<string,mixed>,allow:string[],deny:string[],usernames:string[],lockouts:array<string,int>,notes:string[]}
 */
function lynbro_login_guard_lla_plan() {
	$plan = array(
		'settings'  => array(),
		'allow'     => array(),
		'deny'      => array(),
		'usernames' => array(),
		'lockouts'  => array(),
		'notes'     => array(),
	);

	$base             = lynbro_login_guard_lla_clamp( round( lynbro_login_guard_lla_number( 'lockout_duration' ) / 60 ), 1, 10080 );
	$plan['settings'] = array(
		'limit_attempts'      => 1,
		'ip_max'              => lynbro_login_guard_lla_clamp( lynbro_login_guard_lla_number( 'allowed_retries' ), 1, 1000 ),
		'ip_window_minutes'   => lynbro_login_guard_lla_clamp( round( lynbro_login_guard_lla_number( 'valid_duration' ) / 60 ), 1, 1440 ),
		'lockout_minutes'     => $base,
		'lockout_max_minutes' => lynbro_login_guard_lla_clamp( round( lynbro_login_guard_lla_number( 'long_duration' ) / 60 ), $base, 43200 ),
	);
	$plan['settings']['lockout_escalate'] = $plan['settings']['lockout_max_minutes'] > $base ? 1 : 0;

	// Where the visitor's address comes from.
	$origins = array_map( 'strtoupper', lynbro_login_guard_lla_list( lynbro_login_guard_lla_get( 'trusted_ip_origins' ) ) );
	$client  = strtoupper( (string) lynbro_login_guard_lla_get( 'client_type' ) );
	if ( in_array( 'HTTP_CF_CONNECTING_IP', $origins, true ) ) {
		$plan['settings']['ip_source'] = 'cloudflare';
	} elseif ( 'HTTP_X_FORWARDED_FOR' === $client || array_diff( $origins, array( 'REMOTE_ADDR' ) ) ) {
		$plan['notes'][] = __( 'Limit Login Attempts read the visitor\'s address from a forwarded header sent by anyone. Login Guard believes that header only from a proxy you name, so the address source was not copied: if the site is behind a proxy or load balancer, name it under Settings → "Your proxy".', 'lynbro-login-guard' );
	}

	$allow             = lynbro_login_guard_lla_ip_entries( lynbro_login_guard_lla_list( lynbro_login_guard_lla_get( 'whitelist' ) ) );
	$deny              = lynbro_login_guard_lla_ip_entries( lynbro_login_guard_lla_list( lynbro_login_guard_lla_get( 'blacklist' ) ) );
	$plan['allow']     = $allow['entries'];
	$plan['deny']      = $deny['entries'];
	$plan['usernames'] = array();
	$admins            = array();
	foreach ( lynbro_login_guard_lla_list( lynbro_login_guard_lla_get( 'blacklist_usernames' ) ) as $name ) {
		// Refusing an administrator's own name locks that person out; the
		// import may run from WP-CLI, where nobody is signed in to protect.
		$account = get_user_by( 'login', $name );
		if ( $account && user_can( $account, 'manage_options' ) ) {
			$admins[] = $name;
			continue;
		}
		$plan['usernames'][] = strtolower( $name );
	}
	if ( $admins ) {
		$plan['notes'][] = sprintf(
			/* translators: %s: usernames, comma separated. */
			__( 'Not added to the refused usernames, because they are administrator accounts on this site and refusing them would lock those people out: %s', 'lynbro-login-guard' ),
			implode( ', ', $admins )
		);
	}
	$skipped           = array_merge( $allow['skipped'], $deny['skipped'] );
	if ( $skipped ) {
		$plan['notes'][] = sprintf(
			/* translators: %s: the list entries that could not be read, comma separated. */
			__( 'Not understood as an address or range, so left out: %s', 'lynbro-login-guard' ),
			implode( ', ', $skipped )
		);
	}

	$allowed_names = lynbro_login_guard_lla_list( lynbro_login_guard_lla_get( 'whitelist_usernames' ) );
	if ( $allowed_names ) {
		$plan['notes'][] = sprintf(
			/* translators: %s: usernames, comma separated. */
			__( 'Always-allowed usernames are not copied (%s): a name is something anybody can type. To let a person through every time, add the address they sign in from to the allowed addresses instead.', 'lynbro-login-guard' ),
			implode( ', ', $allowed_names )
		);
	}

	$lockouts = lynbro_login_guard_lla_get( 'lockouts' );
	$unread   = 0;
	foreach ( is_array( $lockouts ) ? $lockouts : array() as $subject => $until ) {
		if ( (int) $until <= time() ) {
			continue;
		}
		if ( lynbro_login_guard_lla_lockout_is_address( (string) $subject ) ) {
			$plan['lockouts'][ strtolower( (string) $subject ) ] = (int) $until;
		} else {
			++$unread;
		}
	}
	if ( $unread ) {
		$plan['notes'][] = sprintf(
			/* translators: %d: number of lockouts. */
			_n( '%d running lockout is stored under a scrambled or shortened address and cannot be carried over; it ends on its own.', '%d running lockouts are stored under scrambled or shortened addresses and cannot be carried over; they end on their own.', $unread, 'lynbro-login-guard' ),
			$unread
		);
	}

	if ( 'custom' === (string) lynbro_login_guard_lla_get( 'active_app' ) ) {
		$plan['notes'][] = __( 'Limit Login Attempts Reloaded is connected to its cloud service. Rules kept there are not stored on this site and cannot be read from here; copy the ones you need from your account there.', 'lynbro-login-guard' );
	}

	return $plan;
}

/**
 * The plan as sentences an owner can check before pressing the button.
 *
 * @param array<string,mixed> $plan From lynbro_login_guard_lla_plan().
 * @return string[]
 */
function lynbro_login_guard_lla_plan_lines( $plan ) {
	$lines = array();
	$s     = $plan['settings'];
	$lines[] = sprintf(
		/* translators: 1: number of failed sign-ins, 2: minutes in the window, 3: minutes of the lockout. */
		__( 'Limit: %1$d failed sign-ins from one address within %2$d minutes, then a %3$d-minute lockout.', 'lynbro-login-guard' ),
		$s['ip_max'],
		$s['ip_window_minutes'],
		$s['lockout_minutes']
	);
	if ( ! empty( $s['lockout_escalate'] ) ) {
		$lines[] = sprintf(
			/* translators: %d: the longest lockout in minutes. */
			__( 'Repeat offenders wait longer each time, up to %d minutes.', 'lynbro-login-guard' ),
			$s['lockout_max_minutes']
		);
	}
	if ( isset( $s['ip_source'] ) && 'cloudflare' === $s['ip_source'] ) {
		$lines[] = __( 'The visitor\'s address is read from Cloudflare.', 'lynbro-login-guard' );
	}
	$counts = array(
		/* translators: %d: number of addresses. */
		'allow'     => _n( '%d address always allowed.', '%d addresses always allowed.', count( $plan['allow'] ), 'lynbro-login-guard' ),
		/* translators: %d: number of addresses. */
		'deny'      => _n( '%d address always refused.', '%d addresses always refused.', count( $plan['deny'] ), 'lynbro-login-guard' ),
		/* translators: %d: number of usernames. */
		'usernames' => _n( '%d username refused.', '%d usernames refused.', count( $plan['usernames'] ), 'lynbro-login-guard' ),
		/* translators: %d: number of lockouts. */
		'lockouts'  => _n( '%d lockout still running, kept until it ends.', '%d lockouts still running, each kept until it ends.', count( $plan['lockouts'] ), 'lynbro-login-guard' ),
	);
	foreach ( $counts as $key => $text ) {
		if ( count( $plan[ $key ] ) ) {
			$lines[] = sprintf( $text, count( $plan[ $key ] ) );
		}
	}
	return $lines;
}

/**
 * Add entries to a newline-separated list, keeping what is there.
 *
 * @param string   $current Stored list.
 * @param string[] $add     Entries to add.
 * @return string
 */
function lynbro_login_guard_lla_merge_list( $current, $add ) {
	return trim( (string) $current . "\n" . implode( "\n", $add ) );
}

/**
 * Copy Limit Login Attempts' settings, lists and running lockouts.
 *
 * Settings go through the same checks as the settings form, so nothing can be
 * imported that could not have been typed in — including the rule that the
 * owner's own username is never refused.
 *
 * @return array{error:string,lines:string[],notes:string[]}
 */
function lynbro_login_guard_import_lla() {
	if ( ! lynbro_login_guard_lla_found() ) {
		return array(
			'error' => __( 'Limit Login Attempts has nothing stored on this site.', 'lynbro-login-guard' ),
			'lines' => array(),
			'notes' => array(),
		);
	}
	$plan    = lynbro_login_guard_lla_plan();
	$options = array_merge( lynbro_login_guard_options(), $plan['settings'] );

	$options['ip_allowlist'] = lynbro_login_guard_lla_merge_list( $options['ip_allowlist'], $plan['allow'] );
	$options['ip_denylist']  = lynbro_login_guard_lla_merge_list( $options['ip_denylist'], $plan['deny'] );
	if ( $plan['usernames'] ) {
		$options['blocked_usernames'] = lynbro_login_guard_lla_merge_list( $options['blocked_usernames'], $plan['usernames'] );
		$options['block_usernames']   = 1;
	}

	$options = lynbro_login_guard_sanitize_options( $options );
	if ( lynbro_login_guard_uses_network_settings() ) {
		update_site_option( LYNBRO_LOGIN_GUARD_NETWORK_OPTION, $options );
	} else {
		update_option( LYNBRO_LOGIN_GUARD_OPTION, $options );
	}
	lynbro_login_guard_flush_options_cache();

	$reason = __( 'Carried over from Limit Login Attempts.', 'lynbro-login-guard' );
	foreach ( $plan['lockouts'] as $subject => $until ) {
		lynbro_login_guard_block_until( 'ip', $subject, $until, $reason );
	}

	update_option( LYNBRO_LOGIN_GUARD_LLA_DONE_OPTION, time(), false );

	return array(
		'error' => '',
		'lines' => lynbro_login_guard_lla_plan_lines( $plan ),
		'notes' => $plan['notes'],
	);
}

/**
 * Stop offering the import.
 *
 * @return void
 */
function lynbro_login_guard_dismiss_lla() {
	update_option( LYNBRO_LOGIN_GUARD_LLA_DONE_OPTION, -1, false );
}
