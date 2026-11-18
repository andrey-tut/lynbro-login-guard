<?php
/**
 * Settings schema, defaults and sanitising.
 *
 * One option array drives everything. There is no hidden state, no remote
 * configuration and nothing the plugin decides for itself that is not written
 * down here — a site owner can export this, read it and put it back.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

define( 'LYNBRO_LOGIN_GUARD_OPTION', 'lynbro_login_guard_options' );
define( 'LYNBRO_LOGIN_GUARD_NETWORK_OPTION', 'lynbro_login_guard_network_options' ); // Site option: the network's settings.
define( 'LYNBRO_LOGIN_GUARD_OWN_OPTION', 'lynbro_login_guard_own_settings' );        // Per site: 1 = this site keeps its own.

/**
 * Default settings.
 *
 * The defaults are chosen so that a fresh activation changes nothing a site
 * owner has not asked for. Hiding the login address moves the front door, so it
 * stays off until the owner picks a slug and confirms it; the failed-sign-in
 * limiter is on, because it cannot lock anybody out permanently and it is the
 * part that actually stops a brute force.
 *
 * @return array<string,mixed>
 */
function lynbro_login_guard_default_options() {
	return array(
		// -- Login address -------------------------------------------------
		'hide_login'          => 0,
		'login_slug'          => '',
		'hidden_behaviour'    => '404',   // 404 | home | custom.
		'hidden_redirect_url' => '',
		'admin_behaviour'     => '404',   // 404 | login — what a signed-out visitor gets at /wp-admin/.
		'email_on_change'     => 1,
		'hide_front_links'    => 0,       // Drop "Log in" / "Register" links for visitors while hiding.

		// -- Failed sign-in limiting ---------------------------------------
		'limit_attempts'      => 1,
		'ip_max'              => 8,
		'ip_window_minutes'   => 15,
		'user_max'            => 12,
		'user_window_minutes' => 60,
		'lockout_minutes'     => 20,
		'lockout_escalate'    => 1,
		'lockout_max_minutes' => 1440,

		// -- Two-factor ----------------------------------------------------
		'twofactor'           => 1,       // Offer TOTP enrolment at all.
		'twofactor_roles'     => '',      // Roles that must use it, comma separated.
		'twofactor_window'    => 1,       // Accepted drift, in 30-second steps.

		// -- Hardening -----------------------------------------------------
		'block_usernames'     => 0,
		'blocked_usernames'   => "admin\nadministrator\nroot\ntest",
		'uniform_errors'      => 1,
		'block_author_scan'   => 1,
		'block_rest_users'    => 0,
		'disable_xmlrpc'      => 0,

		// -- Who may reach the login screen at all -------------------------
		'ip_allowlist'        => '',
		'ip_denylist'         => '',
		'ip_source'           => 'remote', // remote | cloudflare | proxy — where the visitor address comes from.
		'trusted_proxies'     => '',
		'proxy_header'        => 'X-Forwarded-For',
		'country_mode'        => 'off',   // off | allow | deny.
		'country_list'        => '',
		'country_source'      => 'auto',  // auto | cf | geoip | header.
		'country_header'      => '',

		// -- Journal -------------------------------------------------------
		'log_enabled'         => 1,
		'log_success'         => 0,
		'log_retention_days'  => 30,
		'store_ip'            => 1,
	);
}

/**
 * Current settings, defaults filled in for any key a stored option predates.
 *
 * @return array<string,mixed>
 */
function lynbro_login_guard_options() {
	// Keyed per site: a request that switches between sites of a network must
	// never answer for one site with another site's settings.
	$key = lynbro_login_guard_uses_network_settings() ? 'network' : 'site-' . get_current_blog_id();
	if ( ! isset( $GLOBALS['lynbro_login_guard_options_cache'][ $key ] ) ) {
		$stored = 'network' === $key
			? get_site_option( LYNBRO_LOGIN_GUARD_NETWORK_OPTION, array() )
			: get_option( LYNBRO_LOGIN_GUARD_OPTION, array() );
		$GLOBALS['lynbro_login_guard_options_cache'][ $key ] = wp_parse_args(
			is_array( $stored ) ? $stored : array(),
			lynbro_login_guard_default_options()
		);
	}
	return $GLOBALS['lynbro_login_guard_options_cache'][ $key ];
}

/**
 * Is the plugin switched on for the whole network?
 *
 * Then one set of settings, kept on the network, protects every site — the
 * ones that exist today and the ones created tomorrow — without anything
 * being written into each site. Exactly what WPS Hide Login and friends do on
 * a network, so moving over changes nothing a visitor can see.
 *
 * @return bool
 */
function lynbro_login_guard_network_mode() {
	if ( ! is_multisite() ) {
		return false;
	}
	$network = (array) get_site_option( 'active_sitewide_plugins', array() );
	return isset( $network[ plugin_basename( LYNBRO_LOGIN_GUARD_FILE ) ] );
}

/**
 * Does this site (or this screen) follow the network's settings?
 *
 * Network admin screens always edit the network's settings. A site follows
 * them unless a network administrator gave it its own.
 *
 * @param int|null $blog_id Site id; null for the current one.
 * @return bool
 */
function lynbro_login_guard_uses_network_settings( $blog_id = null ) {
	if ( ! lynbro_login_guard_network_mode() ) {
		return false;
	}
	if ( null === $blog_id && function_exists( 'is_network_admin' ) && is_network_admin() ) {
		return true;
	}
	$own = null === $blog_id ? get_option( LYNBRO_LOGIN_GUARD_OWN_OPTION ) : get_blog_option( (int) $blog_id, LYNBRO_LOGIN_GUARD_OWN_OPTION );
	return empty( $own );
}

/**
 * Who may give one site its own settings or put it back on the network's.
 *
 * Network administrators only, by default: a site administrator who could
 * switch the guard off for their own site would be a hole in the network's.
 *
 * @return bool
 */
function lynbro_login_guard_can_override_site() {
	$cap = (string) apply_filters( 'lynbro_login_guard_site_override_cap', 'manage_network_options' );
	return current_user_can( $cap );
}

/**
 * Give the current site its own settings (a copy of the network's to start
 * from), or put it back on the network's. The site's own copy is kept either
 * way, so switching back and forth loses nothing.
 *
 * @param bool $own True for own settings.
 * @return void
 */
function lynbro_login_guard_set_site_own( $own ) {
	if ( $own ) {
		$network = wp_parse_args( (array) get_site_option( LYNBRO_LOGIN_GUARD_NETWORK_OPTION, array() ), lynbro_login_guard_default_options() );
		update_option( LYNBRO_LOGIN_GUARD_OPTION, $network );
		update_option( LYNBRO_LOGIN_GUARD_OWN_OPTION, 1 );
	} else {
		delete_option( LYNBRO_LOGIN_GUARD_OWN_OPTION );
	}
	lynbro_login_guard_flush_options_cache();
}

/**
 * Sites of the network on which a login address is already taken by a page,
 * post, category or tag, so the shared address would be a 404 there.
 *
 * @param string $slug Proposed address.
 * @return array<int,string> blog_id => "site: reason".
 */
function lynbro_login_guard_network_slug_collisions( $slug ) {
	$out = array();
	if ( ! is_multisite() || '' === (string) $slug ) {
		return $out;
	}
	foreach ( get_sites( array( 'fields' => 'ids', 'number' => 1000 ) ) as $blog_id ) {
		if ( ! lynbro_login_guard_uses_network_settings( (int) $blog_id ) ) {
			continue;
		}
		switch_to_blog( (int) $blog_id );
		$problem = lynbro_login_guard_slug_collision( $slug );
		$name    = untrailingslashit( preg_replace( '#^https?://#', '', home_url( '/' ) ) );
		restore_current_blog();
		if ( '' !== $problem ) {
			$out[ (int) $blog_id ] = $name . ': ' . $problem;
		}
	}
	return $out;
}

/**
 * One setting.
 *
 * @param string $key           Setting name.
 * @param mixed  $default_value Fallback when the key is unknown.
 * @return mixed
 */
function lynbro_login_guard_option( $key, $default_value = null ) {
	$options = lynbro_login_guard_options();
	return array_key_exists( $key, $options ) ? $options[ $key ] : $default_value;
}

/**
 * Forget the in-request settings cache. Called after a save and by the tests.
 *
 * @return void
 */
function lynbro_login_guard_flush_options_cache() {
	unset( $GLOBALS['lynbro_login_guard_options_cache'] );
}

/**
 * Paths a login slug may not take, because something else already answers there.
 *
 * Choosing one of these is the single most common way people end up with the
 * "my custom login URL is a 404" problem: WordPress, or the web server, gets
 * to that path first and the login screen never runs.
 *
 * @return string[]
 */
function lynbro_login_guard_reserved_slugs() {
	return array(
		'wp-admin',
		'wp-content',
		'wp-includes',
		'wp-login',
		'wp-login.php',
		'wp-json',
		'wp-cron',
		'wp-signup',
		'wp-activate',
		'wp-trackback',
		'wp-comments-post',
		'xmlrpc',
		'admin',
		'index.php',
		'feed',
		'rss',
		'rss2',
		'atom',
		'rdf',
		'embed',
		'page',
		'comments',
		'author',
		'category',
		'tag',
		'search',
		'robots.txt',
		'sitemap.xml',
		'favicon.ico',
	);
}

/**
 * Judge a proposed login slug and say, in a sentence, what is wrong with it.
 *
 * Returning the reason rather than a bare boolean is the point: a slug that is
 * silently rejected teaches the owner nothing, and a slug that is silently
 * accepted and then 404s teaches them to uninstall the plugin.
 *
 * @param string $slug Proposed slug, already sanitised to a title.
 * @return string Empty string when the slug is usable, otherwise the reason.
 */
function lynbro_login_guard_slug_problem( $slug ) {
	$slug = (string) $slug;

	if ( '' === $slug ) {
		return __( 'Enter an address for the login page.', 'lynbro-login-guard' );
	}
	if ( strlen( $slug ) < 3 ) {
		return __( 'Use at least three characters — a one-letter address is guessed in seconds.', 'lynbro-login-guard' );
	}
	if ( strlen( $slug ) > 64 ) {
		return __( 'That address is too long. Keep it under 64 characters.', 'lynbro-login-guard' );
	}
	if ( ! preg_match( '/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/', $slug ) ) {
		return __( 'Use lower-case letters, numbers and hyphens only, and do not start or end with a hyphen.', 'lynbro-login-guard' );
	}
	if ( in_array( $slug, lynbro_login_guard_reserved_slugs(), true ) ) {
		/* translators: %s: the reserved address the owner tried to use. */
		return sprintf( __( '%s is reserved by WordPress. Pick a different address, or the login page will be a 404.', 'lynbro-login-guard' ), $slug );
	}

	/**
	 * Filter the reserved-slug verdict before the site's own content is checked.
	 *
	 * @param string $problem Reason so far, empty when the slug looks usable.
	 * @param string $slug    Proposed slug.
	 */
	$problem = (string) apply_filters( 'lynbro_login_guard_slug_problem', '', $slug );
	if ( '' !== $problem ) {
		return $problem;
	}

	return lynbro_login_guard_slug_collision( $slug );
}

/**
 * Does the site already have a page, post or term living at this path?
 *
 * Split out from the validation above so the tests can exercise the rules that
 * need no database, and so a site that is mid-import does not get a confusing
 * answer from a half-built rewrite table.
 *
 * @param string $slug Proposed slug.
 * @return string Empty string when nothing collides, otherwise the reason.
 */
function lynbro_login_guard_slug_collision( $slug ) {
	if ( ! function_exists( 'get_page_by_path' ) ) {
		return '';
	}
	$existing = get_page_by_path( $slug, OBJECT, array( 'page', 'post' ) );
	if ( $existing ) {
		/* translators: %s: the address the owner tried to use. */
		return sprintf( __( 'You already have a page or post at /%s/. The login page would never be reached.', 'lynbro-login-guard' ), $slug );
	}
	foreach ( array( 'category', 'post_tag' ) as $taxonomy ) {
		if ( get_term_by( 'slug', $slug, $taxonomy ) ) {
			/* translators: %s: the address the owner tried to use. */
			return sprintf( __( 'A category or tag already uses /%s/. Pick a different address.', 'lynbro-login-guard' ), $slug );
		}
	}
	return '';
}

/**
 * Sanitise a submitted settings array against the schema.
 *
 * Unknown keys are dropped, numbers are clamped to sane ranges and free-text
 * lists are cleaned line by line. Nothing here can hold executable content.
 *
 * A rejected login slug does not silently disable hiding: the previous slug is
 * kept and the reason is handed to the settings screen, because turning the
 * feature off behind the owner's back is exactly the kind of silent decision
 * this plugin exists to avoid.
 *
 * @param mixed $input Raw input from the settings form.
 * @return array<string,mixed>
 */
function lynbro_login_guard_sanitize_options( $input ) {
	$defaults = lynbro_login_guard_default_options();
	$current  = lynbro_login_guard_options();
	$input    = is_array( $input ) ? $input : array();
	$out      = array();

	$ranges = array(
		'ip_max'              => array( 1, 1000 ),
		'ip_window_minutes'   => array( 1, 1440 ),
		'user_max'            => array( 1, 1000 ),
		'user_window_minutes' => array( 1, 10080 ),
		'lockout_minutes'     => array( 1, 10080 ),
		'lockout_max_minutes' => array( 1, 43200 ),
		'twofactor_window'    => array( 0, 10 ),
		'log_retention_days'  => array( 1, 3650 ),
	);

	foreach ( $defaults as $key => $default_value ) {
		if ( isset( $ranges[ $key ] ) ) {
			$value       = isset( $input[ $key ] ) ? (int) $input[ $key ] : (int) $default_value;
			$out[ $key ] = max( $ranges[ $key ][0], min( $ranges[ $key ][1], $value ) );
			continue;
		}
		if ( is_int( $default_value ) ) { // Everything left that is an int is a 0/1 switch.
			$out[ $key ] = empty( $input[ $key ] ) ? 0 : 1;
			continue;
		}
		switch ( $key ) {
			case 'login_slug':
				$out[ $key ] = lynbro_login_guard_sanitize_slug( isset( $input[ $key ] ) ? $input[ $key ] : '' );
				break;
			case 'hidden_behaviour':
				$out[ $key ] = lynbro_login_guard_pick( $input, $key, array( '404', 'home', 'custom' ), '404' );
				break;
			case 'admin_behaviour':
				$out[ $key ] = lynbro_login_guard_pick( $input, $key, array( '404', 'login' ), '404' );
				break;
			case 'country_mode':
				$out[ $key ] = lynbro_login_guard_pick( $input, $key, array( 'off', 'allow', 'deny' ), 'off' );
				break;
			case 'ip_source':
				$out[ $key ] = lynbro_login_guard_pick( $input, $key, array( 'remote', 'cloudflare', 'proxy' ), 'remote' );
				break;
			case 'proxy_header':
				$header      = isset( $input[ $key ] ) ? trim( (string) $input[ $key ] ) : '';
				$header      = (string) preg_replace( '/[^A-Za-z0-9-]/', '', $header );
				$out[ $key ] = '' === $header ? 'X-Forwarded-For' : $header;
				break;
			case 'country_source':
				$out[ $key ] = lynbro_login_guard_pick( $input, $key, array( 'auto', 'cf', 'geoip', 'header' ), 'auto' );
				break;
			case 'hidden_redirect_url':
				$out[ $key ] = esc_url_raw( isset( $input[ $key ] ) ? (string) $input[ $key ] : '' );
				break;
			case 'country_header':
				$header      = isset( $input[ $key ] ) ? strtoupper( (string) $input[ $key ] ) : '';
				$out[ $key ] = (string) preg_replace( '/[^A-Z0-9_]/', '', $header );
				break;
			case 'country_list':
				$out[ $key ] = lynbro_login_guard_sanitize_countries( isset( $input[ $key ] ) ? $input[ $key ] : '' );
				break;
			case 'twofactor_roles':
				$out[ $key ] = lynbro_login_guard_sanitize_roles( isset( $input[ $key ] ) ? $input[ $key ] : array() );
				break;
			case 'blocked_usernames':
			case 'ip_allowlist':
			case 'ip_denylist':
			case 'trusted_proxies':
				$out[ $key ] = lynbro_login_guard_sanitize_list( isset( $input[ $key ] ) ? $input[ $key ] : '' );
				break;
			default:
				$out[ $key ] = $default_value;
		}
	}

	// Hiding the login page needs a usable address. If the one submitted is not
	// usable, keep whatever was working before and say why on the screen.
	$problem = lynbro_login_guard_slug_problem( $out['login_slug'] );
	if ( $out['hide_login'] && '' !== $problem ) {
		$out['hide_login'] = (int) $current['hide_login'];
		$out['login_slug'] = (string) $current['login_slug'];
		if ( function_exists( 'add_settings_error' ) ) {
			add_settings_error( LYNBRO_LOGIN_GUARD_OPTION, 'lynbro_login_guard_slug', $problem, 'error' );
		}
	}

	// A custom destination for the hidden address needs an address to go to.
	if ( 'custom' === $out['hidden_behaviour'] && '' === $out['hidden_redirect_url'] ) {
		$out['hidden_behaviour'] = '404';
	}

	// An escalating lockout that cannot grow is not escalating.
	if ( $out['lockout_max_minutes'] < $out['lockout_minutes'] ) {
		$out['lockout_max_minutes'] = $out['lockout_minutes'];
	}

	// "Trust my proxy" with no proxy named trusts nobody; say so rather than
	// let the owner believe the setting is doing something.
	if ( 'proxy' === $out['ip_source'] && '' === trim( $out['trusted_proxies'] ) ) {
		$out['ip_source'] = 'remote';
		if ( function_exists( 'add_settings_error' ) ) {
			add_settings_error(
				LYNBRO_LOGIN_GUARD_OPTION,
				'lynbro_login_guard_proxy',
				__( 'A forwarded address is only read from a proxy you name. Add your proxy\'s address under "Your proxy" and choose that option again.', 'lynbro-login-guard' ),
				'error'
			);
		}
	}

	// Refusing to sign in as a name that belongs to the person doing the
	// refusing is how people lock themselves out of their own site.
	$out = lynbro_login_guard_guard_own_username( $out );

	return $out;
}

/**
 * Do not let the owner block the username they are signed in with.
 *
 * @param array<string,mixed> $out Sanitised settings.
 * @return array<string,mixed>
 */
function lynbro_login_guard_guard_own_username( $out ) {
	if ( empty( $out['block_usernames'] ) || ! function_exists( 'wp_get_current_user' ) ) {
		return $out;
	}
	$user = wp_get_current_user();
	if ( ! $user || ! $user->exists() ) {
		return $out;
	}
	$blocked = array_map( 'strtolower', lynbro_login_guard_lines( $out['blocked_usernames'] ) );
	if ( ! in_array( strtolower( $user->user_login ), $blocked, true ) ) {
		return $out;
	}
	$out['block_usernames'] = 0;
	if ( function_exists( 'add_settings_error' ) ) {
		add_settings_error(
			LYNBRO_LOGIN_GUARD_OPTION,
			'lynbro_login_guard_self_block',
			sprintf(
				/* translators: %s: the username the owner is currently signed in with. */
				__( 'Refusing blocked usernames was left switched off: your own account is called %s, and turning it on would lock you out at the next sign-in. Rename the account first, or take that name off the list.', 'lynbro-login-guard' ),
				$user->user_login
			),
			'error'
		);
	}
	return $out;
}

/**
 * Pick one value out of a fixed vocabulary.
 *
 * @param array<string,mixed> $input   Raw input.
 * @param string              $key     Key to read.
 * @param string[]            $allowed Permitted values.
 * @param string              $fallback Value used when the input is not permitted.
 * @return string
 */
function lynbro_login_guard_pick( $input, $key, $allowed, $fallback ) {
	$value = isset( $input[ $key ] ) ? sanitize_key( (string) $input[ $key ] ) : '';
	return in_array( $value, $allowed, true ) ? $value : $fallback;
}

/**
 * Clean a proposed login slug down to the shape a URL path can hold.
 *
 * @param mixed $raw Raw input.
 * @return string
 */
function lynbro_login_guard_sanitize_slug( $raw ) {
	$slug = strtolower( trim( (string) $raw ) );
	$slug = trim( $slug, "/ \t\n\r\0\x0B" );
	// Whatever somebody used as a word break becomes a hyphen, so that typing
	// "Log Ind" gives them log-ind rather than logind.
	$slug = (string) preg_replace( '/[\s_.\/]+/', '-', $slug );
	$slug = (string) preg_replace( '/[^a-z0-9-]/', '', $slug );
	$slug = (string) preg_replace( '/-+/', '-', $slug );
	return trim( $slug, '-' );
}

/**
 * Clean a multi-line list: trim, drop blanks and comments, cap the length.
 *
 * @param mixed $raw Raw textarea content.
 * @return string Normalised, newline-separated list.
 */
function lynbro_login_guard_sanitize_list( $raw ) {
	$lines = preg_split( '/\R/', (string) $raw );
	$out   = array();
	foreach ( (array) $lines as $line ) {
		$line = trim( sanitize_text_field( $line ) );
		if ( '' === $line || 0 === strpos( $line, '#' ) ) {
			continue;
		}
		$key = strtolower( $line );
		if ( ! isset( $out[ $key ] ) ) {
			$out[ $key ] = $line;
		}
		if ( count( $out ) >= 2000 ) {
			break;
		}
	}
	return implode( "\n", array_values( $out ) );
}

/**
 * Clean a list of two-letter country codes.
 *
 * @param mixed $raw Raw input, one code per line or comma separated.
 * @return string Newline-separated upper-case codes.
 */
function lynbro_login_guard_sanitize_countries( $raw ) {
	$parts = preg_split( '/[\s,;]+/', strtoupper( (string) $raw ) );
	$out   = array();
	foreach ( (array) $parts as $part ) {
		$part = (string) preg_replace( '/[^A-Z]/', '', $part );
		if ( 2 === strlen( $part ) && ! in_array( $part, $out, true ) ) {
			$out[] = $part;
		}
	}
	return implode( "\n", $out );
}

/**
 * Clean a set of role names against the roles this site actually has.
 *
 * @param mixed $raw Raw input, an array of role slugs.
 * @return string Comma-separated role slugs.
 */
function lynbro_login_guard_sanitize_roles( $raw ) {
	$known = function_exists( 'wp_roles' ) ? array_keys( wp_roles()->roles ) : array();
	$out   = array();
	foreach ( (array) $raw as $role ) {
		$role = sanitize_key( (string) $role );
		if ( '' === $role || in_array( $role, $out, true ) ) {
			continue;
		}
		if ( ! $known || in_array( $role, $known, true ) ) {
			$out[] = $role;
		}
	}
	return implode( ',', $out );
}

/**
 * Read a stored list as an array of trimmed, lower-cased lines.
 *
 * @param string $raw Newline-separated list.
 * @return string[]
 */
function lynbro_login_guard_lines( $raw ) {
	$out = array();
	foreach ( preg_split( '/\R/', (string) $raw ) as $line ) {
		$line = strtolower( trim( (string) $line ) );
		if ( '' !== $line ) {
			$out[] = $line;
		}
	}
	return $out;
}

/**
 * A stored list setting, as an array.
 *
 * @param string $key Option key holding a newline-separated list.
 * @return string[]
 */
function lynbro_login_guard_list( $key ) {
	return lynbro_login_guard_lines( (string) lynbro_login_guard_option( $key, '' ) );
}
