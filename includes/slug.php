<?php
/**
 * Moving the sign-in page to an address of the owner's choosing.
 *
 * Two things happen here and they are deliberately kept apart:
 *
 * 1. A request for the chosen address is answered with the real WordPress
 *    sign-in page, by loading wp-login.php in place.
 * 2. A request for wp-login.php itself is answered the way the owner asked —
 *    by default, with the theme's own 404 page and a real 404 status.
 *
 * Two decisions here are reactions to how the incumbent plugin fails, and both
 * are written down in PLUGIN.md:
 *
 * - We never rewrite $_SERVER['REQUEST_URI'] to a made-up path. Lying about the
 *   request to every other plugin in the process is where "it broke my site"
 *   and "it left me permanently logged in" come from. Forcing the 404 on the
 *   query object says the same thing without the lie.
 * - Requests that must keep working are named, not guessed: the post-password
 *   form, recovery mode, cron, WP-CLI, the REST API and XML-RPC all reach
 *   wp-login.php untouched, because breaking any of them looks to the owner
 *   like the site is broken rather than like the plugin is working.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Actions on wp-login.php that must keep working at the original address.
 *
 * These are not sign-in screens. Hiding them buys nothing and breaks something:
 * postpass is how a password-protected post is unlocked, and the recovery-mode
 * link is how a site owner gets back in after a fatal error — the one moment
 * when the last thing they need is a hidden door.
 *
 * entered_recovery_mode is deliberately not here. wp-login.php has no screen of
 * its own for it: it falls through to the ordinary sign-in form, so leaving it
 * open served the full form at the old address, with the new address in the
 * form's action, to anybody (audit 2026-11-12). It is open only to a browser
 * that holds a valid recovery-mode cookie — see request_is_exempt().
 *
 * @return string[]
 */
function lynbro_login_guard_open_actions() {
	/**
	 * Filter the wp-login.php actions that are never hidden.
	 *
	 * @param string[] $actions Action names.
	 */
	return (array) apply_filters(
		'lynbro_login_guard_open_actions',
		array( 'postpass', 'enter_recovery_mode' )
	);
}

/**
 * Is the login address actually being moved right now?
 *
 * @return bool
 */
function lynbro_login_guard_hiding() {
	if ( lynbro_login_guard_disabled() ) {
		return false;
	}
	if ( ! lynbro_login_guard_option( 'hide_login' ) ) {
		return false;
	}
	return '' !== lynbro_login_guard_slug();
}

/**
 * The chosen login slug.
 *
 * @return string
 */
function lynbro_login_guard_slug() {
	return lynbro_login_guard_sanitize_slug( lynbro_login_guard_option( 'login_slug', '' ) );
}

/**
 * The address the sign-in page currently answers on.
 *
 * @param string|null $scheme URL scheme.
 * @return string
 */
function lynbro_login_guard_login_url( $scheme = null ) {
	// The "login" scheme, not the stored one. A site whose Home setting still
	// says http while WordPress is served over https would otherwise be handed
	// a sign-in address that drops out of TLS, or bounces in a loop trying to
	// get back into it.
	$scheme = ( null === $scheme || '' === $scheme ) ? 'login' : $scheme;

	if ( ! lynbro_login_guard_hiding() ) {
		return site_url( 'wp-login.php', $scheme );
	}
	$home = home_url( '/', $scheme );
	$slug = lynbro_login_guard_slug();

	// Without pretty permalinks there is no path to match, so the address
	// becomes a query string instead. Same secret, different shape.
	if ( ! get_option( 'permalink_structure' ) ) {
		return $home . '?' . $slug;
	}
	return lynbro_login_guard_trailingslash( $home . $slug );
}

/**
 * Add or drop a trailing slash the way this site's permalinks do.
 *
 * user_trailingslashit() would be the obvious call and cannot be used: it reads
 * the $wp_rewrite global, which does not exist yet when the site_url filter
 * fires during bootstrap. Calling it there produces a PHP warning on every
 * single request of a site running with warnings on — which is how this was
 * found, in a screenshot.
 *
 * @param string $url URL to normalise.
 * @return string
 */
function lynbro_login_guard_trailingslash( $url ) {
	$rewrite = isset( $GLOBALS['wp_rewrite'] ) ? $GLOBALS['wp_rewrite'] : null;
	$slashes = is_object( $rewrite ) && isset( $rewrite->use_trailing_slashes )
		? (bool) $rewrite->use_trailing_slashes
		: true;
	return $slashes ? trailingslashit( $url ) : untrailingslashit( $url );
}

/**
 * Where a request for the old address is sent.
 *
 * @return string
 */
function lynbro_login_guard_hidden_redirect_url() {
	$behaviour = (string) lynbro_login_guard_option( 'hidden_behaviour' );
	if ( 'custom' === $behaviour ) {
		$url = (string) lynbro_login_guard_option( 'hidden_redirect_url' );
		if ( '' !== $url ) {
			return $url;
		}
	}
	return home_url( '/' );
}

/**
 * Should this request be left entirely alone?
 *
 * @return bool
 */
function lynbro_login_guard_request_is_exempt() {
	foreach ( array( 'DOING_AJAX', 'DOING_CRON', 'WP_CLI', 'REST_REQUEST', 'XMLRPC_REQUEST', 'WP_INSTALLING' ) as $constant ) {
		if ( defined( $constant ) && constant( $constant ) ) {
			return true;
		}
	}
	// phpcs:disable WordPress.Security.NonceVerification -- a routing decision made before WordPress has decided anything: the only thing read is which core screen was asked for, and it is reduced to a key and matched against a fixed list.
	$action = isset( $_GET['action'] ) ? sanitize_key( wp_unslash( $_GET['action'] ) ) : '';
	if ( '' === $action && isset( $_POST['action'] ) ) {
		$action = sanitize_key( wp_unslash( $_POST['action'] ) );
	}
	// The recovery link is only a recovery link when it carries its token and
	// key. Without them core falls through to the sign-in form, and the old
	// address would hand the form, and the new address, to anybody who asked.
	$is_link = isset( $_GET['rm_token'], $_GET['rm_key'] );
	// phpcs:enable WordPress.Security.NonceVerification
	if ( 'enter_recovery_mode' === $action && ! $is_link ) {
		return false;
	}
	// Core handles the recovery link while WordPress boots, before any plugin
	// is loaded, and then redirects to wp-login.php?action=entered_recovery_mode
	// with no filter of ours in the way. That screen is the ordinary sign-in
	// form, so it is opened only for the browser the link just gave a valid
	// recovery-mode cookie to.
	if ( 'entered_recovery_mode' === $action ) {
		return lynbro_login_guard_has_recovery_cookie();
	}
	return '' !== $action && in_array( $action, lynbro_login_guard_open_actions(), true );
}

/**
 * Does this browser hold a valid recovery-mode cookie (set by core's link)?
 *
 * @return bool
 */
function lynbro_login_guard_has_recovery_cookie() {
	if ( ! class_exists( 'WP_Recovery_Mode_Cookie_Service' ) ) {
		return false;
	}
	$cookies = new WP_Recovery_Mode_Cookie_Service();
	return $cookies->is_cookie_set() && true === $cookies->validate_cookie();
}

/**
 * Keep the recovery link in core's fatal-error email at wp-login.php.
 *
 * Core builds it from wp_login_url(), which now names the new address, but it
 * only recognises the link at wp-login.php itself: it does so while WordPress
 * boots, before this plugin exists. Pointing the link at the new address made
 * it a 404, in exactly the moment the owner needs it.
 *
 * @param string $url   Link core built.
 * @param string $token Recovery mode token.
 * @param string $key   Recovery mode key.
 * @return string
 */
function lynbro_login_guard_recovery_begin_url( $url, $token, $key ) {
	if ( ! lynbro_login_guard_hiding() ) {
		return $url;
	}
	return add_query_arg(
		array(
			'action'   => 'enter_recovery_mode',
			'rm_token' => $token,
			'rm_key'   => $key,
		),
		// site_url() leaves wp-login.php alone for an open action.
		site_url( 'wp-login.php?action=enter_recovery_mode', 'login' )
	);
}
add_filter( 'recovery_mode_begin_url', 'lynbro_login_guard_recovery_begin_url', 10, 3 );

/**
 * The path this request asked for, without query string, host or trailing slash.
 *
 * @return string
 */
function lynbro_login_guard_request_path() {
	$uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
	$uri = rawurldecode( (string) $uri );
	$path = (string) wp_parse_url( $uri, PHP_URL_PATH );
	return untrailingslashit( $path );
}

/**
 * What kind of request is this, as far as this plugin is concerned?
 *
 * @return string 'login' for the new address, 'hidden' for the old one, '' otherwise.
 */
function lynbro_login_guard_classify_request() {
	if ( ! lynbro_login_guard_hiding() ) {
		return '';
	}

	$path = lynbro_login_guard_request_path();
	$slug = lynbro_login_guard_slug();

	// The new address, as a path. Checked before the exemptions: an open action
	// asked for at the new address is still the sign-in page, not a 404.
	if ( '' !== $path && $path === untrailingslashit( (string) wp_parse_url( home_url( $slug ), PHP_URL_PATH ) ) ) {
		return 'login';
	}
	// The new address, as a query string, for sites without pretty permalinks.
	// The value must be empty: /?my-slug, not /?my-slug=something.
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- routing decision; the value is never read, only its presence.
	if ( ! get_option( 'permalink_structure' ) && isset( $_GET[ $slug ] ) && '' === $_GET[ $slug ] ) {
		return 'login';
	}

	if ( lynbro_login_guard_request_is_exempt() ) {
		return '';
	}

	// The old address.
	$login_path = untrailingslashit( (string) wp_parse_url( site_url( 'wp-login.php' ), PHP_URL_PATH ) );
	if ( '' !== $path && ( $path === $login_path || false !== strpos( $path, '/wp-login.php' ) ) && ! is_admin() ) {
		return 'hidden';
	}
	if ( '' !== $path && false !== strpos( $path, '/wp-register.php' ) && ! is_admin() ) {
		return 'hidden';
	}

	return '';
}

/**
 * Decide, as early as we can, what this request is.
 *
 * Nothing is acted on here — the decision needs init to have run, so that the
 * theme, the rewrite rules and the current user all exist. All this does is
 * remember the verdict and correct $pagenow for the plugins that read it.
 *
 * @return void
 */
function lynbro_login_guard_route() {
	$kind = lynbro_login_guard_classify_request();
	$GLOBALS['lynbro_login_guard_request'] = $kind;

	if ( 'login' === $kind ) {
		global $pagenow;
		$pagenow = 'wp-login.php';
	}
}
add_action( 'plugins_loaded', 'lynbro_login_guard_route', 1 );

/**
 * Act on the verdict, once WordPress is fully loaded.
 *
 * @return void
 */
function lynbro_login_guard_handle_request() {
	$kind = isset( $GLOBALS['lynbro_login_guard_request'] ) ? $GLOBALS['lynbro_login_guard_request'] : '';

	if ( 'login' === $kind ) {
		lynbro_login_guard_serve_login();
		return;
	}
	if ( 'hidden' === $kind ) {
		// Somebody who is already signed in gains nothing from being shut out of
		// their own sign-in page, and shutting them out is how people end up
		// unable to log out. They get the real page.
		if ( is_user_logged_in() ) {
			lynbro_login_guard_serve_login();
			return;
		}
		lynbro_login_guard_serve_hidden();
		return;
	}

	lynbro_login_guard_maybe_guard_admin();
}
add_action( 'wp_loaded', 'lynbro_login_guard_handle_request' );

/**
 * Serve the real sign-in page at whatever address we are answering on.
 *
 * wp-login.php is written to run as the top-level script, so the variables it
 * sets at file scope have to be globals here or the hooks that read them —
 * login_header, login_form_*, login_message — see nothing. The list is taken
 * from wp-login.php itself; naming a variable it does not use costs nothing.
 *
 * @return void
 */
function lynbro_login_guard_serve_login() {
	global $pagenow, $error, $errors, $action, $interim_login, $user_login, $user,
		$redirect_to, $requested_redirect_to, $secure_cookie, $rememberme, $http_post,
		$reauth, $customize_login, $default_actions, $secure, $shake_error_codes,
		$login_link_separator, $wp_error;

	$pagenow = 'wp-login.php';

	// A cached sign-in page is a sign-in page served to the wrong person.
	lynbro_login_guard_no_cache();

	/**
	 * Fires just before the sign-in page is loaded at its new address.
	 */
	do_action( 'lynbro_login_guard_before_login' );

	require_once ABSPATH . 'wp-login.php';
	exit;
}

/**
 * Answer a request for the old address the way the owner asked.
 *
 * @return void
 */
function lynbro_login_guard_serve_hidden() {
	lynbro_login_guard_record_hidden_hit();

	$behaviour = (string) lynbro_login_guard_option( 'hidden_behaviour' );
	if ( 'home' === $behaviour || 'custom' === $behaviour ) {
		lynbro_login_guard_no_cache();
		wp_safe_redirect( lynbro_login_guard_hidden_redirect_url(), 302 );
		exit;
	}

	lynbro_login_guard_serve_404();
}

/**
 * Render the theme's own 404 page, with a real 404 status.
 *
 * The request URI is left alone. WordPress is asked to build its query as
 * usual and then told, in as many words, that this is a 404 — which is both
 * true and something the rest of the request can read correctly.
 *
 * @return void
 */
function lynbro_login_guard_serve_404() {
	global $wp_query, $pagenow;

	$pagenow = 'index.php';

	// template-loader.php only builds a page when wp_using_themes() says so. The
	// filter is read for this one request, which ends right below.
	add_filter( 'wp_using_themes', '__return_true' );

	// Core is helpful about 404s in three ways, and all three undo this feature.
	//
	// wp_redirect_admin_locations() is the one that matters, and it is easy to
	// miss: on any 404 whose path is /wp-login.php it redirects to
	// wp_login_url() — which we have just pointed at the new address, so core
	// hands out the secret we are hiding. On /wp-admin/ it redirects to
	// admin_url(), which is the same address again, so the browser loops.
	// The other two guess a real page from the path or bounce somewhere
	// canonical; neither is wanted for an address meant to lead nowhere.
	remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
	remove_action( 'template_redirect', 'redirect_canonical' );
	add_filter( 'do_redirect_guess_404_permalink', '__return_false' );

	// On /wp-admin/ the request is still is_admin(), and is_admin_bar_showing()
	// answers true for any admin request before its filter runs. The admin bar
	// then calls get_current_screen(), which does not exist outside an admin
	// screen, and the 404 ends as a 500. A 404 for a visitor needs no admin bar.
	remove_action( 'wp_body_open', 'wp_admin_bar_render', 0 );
	remove_action( 'wp_footer', 'wp_admin_bar_render', 1000 );
	remove_action( 'wp_head', '_admin_bar_bump_cb' );

	wp();

	if ( $wp_query instanceof WP_Query ) {
		$wp_query->set_404();
	}
	status_header( 404 );
	lynbro_login_guard_no_cache();

	require_once ABSPATH . WPINC . '/template-loader.php';
	exit;
}

/**
 * Tell every cache in the chain not to keep this response.
 *
 * A page cache that stores the sign-in page, or the 404 that replaced it, is
 * the single most common reason a hidden login "stops working" — and, in the
 * other direction, the reason one visitor's sign-in screen ends up in front of
 * somebody else. The constants are the ones the common page caches look for.
 *
 * Cache-Control alone is not enough, and this is measured rather than assumed.
 * A stock aaPanel nginx — the configuration behind eleven of our own sites —
 * builds its FastCGI cache with `fastcgi_ignore_headers Cache-Control Expires
 * Set-Cookie`, so a response saying `no-store` is stored regardless. The one
 * header nginx will not ignore is X-Accel-Expires, and LiteSpeed wants to be
 * told in its own words. Without those two, every promise this plugin makes
 * about caches is false on exactly the hosting our customers use.
 *
 * @return void
 */
function lynbro_login_guard_no_cache() {
	nocache_headers();
	foreach ( array( 'DONOTCACHEPAGE', 'DONOTCACHEOBJECT', 'DONOTCACHEDB', 'DONOTMINIFY' ) as $constant ) {
		if ( ! defined( $constant ) ) {
			define( $constant, true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.VariableConstantNameFound -- these names belong to the page caches we are asking to stand aside; a prefixed name would say nothing to them.
		}
	}
	if ( ! headers_sent() ) {
		// The one nginx honours even when it is configured to ignore the rest.
		header( 'X-Accel-Expires: 0' );
		header( 'X-LiteSpeed-Cache-Control: no-cache' );
		header( 'Cache-Control: no-cache, no-store, must-revalidate, max-age=0' );
		header( 'Pragma: no-cache' );
	}
}

/**
 * Tell a page cache that the moved sign-in address is not a page.
 *
 * Caches keep a list of paths they never store, and every one of those lists
 * has wp-login.php on it. None of them can have our address on it, because it
 * is whatever the site owner typed. So we say so, through the hook Lynbro Cache
 * offers for exactly this; the headers above cover the caches that have no such
 * hook.
 *
 * @param array<int,string> $paths Paths the cache already refuses to store.
 * @return array<int,string>
 */
function lynbro_login_guard_never_cache_paths( $paths ) {
	if ( ! lynbro_login_guard_hiding() ) {
		return $paths;
	}
	$path = (string) wp_parse_url( lynbro_login_guard_login_url(), PHP_URL_PATH );
	if ( '' !== $path && '/' !== $path ) {
		$paths[] = untrailingslashit( $path );
	}
	return $paths;
}
add_filter( 'lynbro_cache_never_cache_paths', 'lynbro_login_guard_never_cache_paths' );

/**
 * Note that somebody looked for the old address, without filling the journal.
 *
 * Bots hammer wp-login.php by the thousand. One row per address per hour says
 * everything a site owner needs to know and leaves the journal readable.
 *
 * @return void
 */
function lynbro_login_guard_record_hidden_hit() {
	$ip  = lynbro_login_guard_client_ip();
	$key = 'lynbro_lg_hidden_' . md5( $ip );
	if ( get_transient( $key ) ) {
		return;
	}
	set_transient( $key, 1, HOUR_IN_SECONDS );

	lynbro_login_guard_log(
		array(
			'event'       => 'hidden_hit',
			'outcome'     => 'hidden',
			'ip'          => $ip,
			'reason_code' => 'old_address',
			'reason'      => __( 'Something asked for wp-login.php, which is no longer the sign-in address. Further visits from this address are not recorded for an hour.', 'lynbro-login-guard' ),
		)
	);
}

/* -------------------------------------------------------------------------
 * Rewriting the addresses WordPress hands out
 * ---------------------------------------------------------------------- */

/**
 * Replace wp-login.php in a URL WordPress just built.
 *
 * @param string      $url    The URL.
 * @param string|null $scheme Scheme in use.
 * @return string
 */
function lynbro_login_guard_filter_login_url( $url, $scheme = null ) {
	if ( ! lynbro_login_guard_hiding() ) {
		return $url;
	}
	if ( false === strpos( (string) $url, 'wp-login.php' ) ) {
		return $url;
	}

	$parts = wp_parse_url( $url );
	$query = array();
	if ( ! empty( $parts['query'] ) ) {
		parse_str( $parts['query'], $query );
	}
	// The actions that stay put keep their original address, or the feature they
	// belong to stops working.
	if ( isset( $query['action'] ) && in_array( (string) $query['action'], lynbro_login_guard_open_actions(), true ) ) {
		return $url;
	}

	$new = lynbro_login_guard_login_url( is_ssl() ? 'https' : $scheme );
	return $query ? add_query_arg( $query, $new ) : $new;
}

/**
 * site_url() built a login address; point it at the new one.
 *
 * @param string      $url    The URL.
 * @param string      $path   Path passed to site_url().
 * @param string|null $scheme Scheme.
 * @param int|null    $blog_id Site id.
 * @return string
 */
function lynbro_login_guard_site_url( $url, $path = '', $scheme = null, $blog_id = null ) {
	unset( $path, $blog_id );
	return lynbro_login_guard_filter_login_url( $url, $scheme );
}
add_filter( 'site_url', 'lynbro_login_guard_site_url', 10, 4 );

/**
 * The same, for a network.
 *
 * @param string      $url    The URL.
 * @param string      $path   Path passed to network_site_url().
 * @param string|null $scheme Scheme.
 * @return string
 */
function lynbro_login_guard_network_site_url( $url, $path = '', $scheme = null ) {
	unset( $path );
	return lynbro_login_guard_filter_login_url( $url, $scheme );
}
add_filter( 'network_site_url', 'lynbro_login_guard_network_site_url', 10, 3 );

/**
 * Something is redirecting to wp-login.php; send it to the new address instead.
 *
 * @param string $location Target URL.
 * @param int    $status   HTTP status.
 * @return string
 */
function lynbro_login_guard_redirect( $location, $status = 302 ) {
	unset( $status );
	return lynbro_login_guard_filter_login_url( $location );
}
add_filter( 'wp_redirect', 'lynbro_login_guard_redirect', 10, 2 );

/**
 * wp_login_url() and friends.
 *
 * @param string $login_url    Built URL.
 * @param string $redirect     Where to go after signing in.
 * @param bool   $force_reauth Whether re-authentication was forced.
 * @return string
 */
function lynbro_login_guard_login_url_filter( $login_url, $redirect = '', $force_reauth = false ) {
	unset( $redirect, $force_reauth );
	return lynbro_login_guard_filter_login_url( $login_url );
}
add_filter( 'login_url', 'lynbro_login_guard_login_url_filter', 10, 3 );
add_filter( 'logout_url', 'lynbro_login_guard_login_url_filter', 10, 3 );
add_filter( 'lostpassword_url', 'lynbro_login_guard_login_url_filter', 10, 3 );
add_filter( 'register_url', 'lynbro_login_guard_login_url_filter', 10, 3 );

/**
 * Stop WordPress from handing the new address out for free.
 *
 * Core has a convenience on the front end: any 404 at /login, /wp-login.php,
 * /admin or /dashboard is redirected to the real sign-in or admin address.
 * With the sign-in page moved, that convenience is a leak — anyone can open
 * /login and read the new address out of their own address bar — and on a
 * request for /wp-admin/ that we answer with a 404 it redirects to /wp-admin/,
 * which is the same address again and loops the browser.
 *
 * Found the honest way: the redirect showed up in a live test and the stack
 * trace pointed straight at core.
 *
 * @return void
 */
function lynbro_login_guard_drop_core_login_shortcuts() {
	if ( ! lynbro_login_guard_hiding() ) {
		return;
	}
	remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
}
add_action( 'template_redirect', 'lynbro_login_guard_drop_core_login_shortcuts', 1 );
add_action( 'wp_loaded', 'lynbro_login_guard_drop_core_login_shortcuts', 0 );

/* -------------------------------------------------------------------------
 * /wp-admin/ for somebody who is not signed in
 * ---------------------------------------------------------------------- */

/**
 * Is this request headed for the admin, however it got routed?
 *
 * is_admin() alone is not enough: a request for /wp-admin/ that the web server
 * hands to the front controller instead never sets it, and then the path is
 * just a 404 like any other.
 *
 * @return bool
 */
function lynbro_login_guard_is_admin_request() {
	global $pagenow;

	// The front end's two ways of talking to the admin are meant to be
	// reachable without an account, and closing them breaks working sites.
	$open = array( 'admin-post.php', 'admin-ajax.php' );
	if ( in_array( (string) $pagenow, $open, true ) ) {
		return false;
	}
	$path = lynbro_login_guard_request_path();
	foreach ( $open as $file ) {
		if ( false !== strpos( $path, '/' . $file ) ) {
			return false;
		}
	}
	if ( is_admin() ) {
		return true;
	}
	$admin_path = untrailingslashit( (string) wp_parse_url( admin_url(), PHP_URL_PATH ) );
	return '' !== $admin_path && 0 === strpos( $path . '/', $admin_path . '/' );
}

/**
 * Decide what a signed-out visitor gets when they open an admin address.
 *
 * Left to itself WordPress bounces them to the sign-in page, which now means
 * bouncing them to the address we have just hidden — anybody could read it off
 * their own address bar. So by default they get the same 404 as the old login
 * address, and the setting says plainly what that costs: the link they clicked
 * is not remembered, because there is nowhere safe to remember it to.
 *
 * @return void
 */
function lynbro_login_guard_maybe_guard_admin() {
	if ( ! lynbro_login_guard_hiding() ) {
		return;
	}
	if ( '404' !== lynbro_login_guard_option( 'admin_behaviour' ) ) {
		return;
	}
	if ( ! lynbro_login_guard_is_admin_request() || is_user_logged_in() || lynbro_login_guard_request_is_exempt() ) {
		return;
	}

	lynbro_login_guard_serve_404();
}

/**
 * Keep the new address out of the "Log in" and "Register" links on public pages.
 *
 * Those links are built from the address we moved the page to, so the Meta
 * widget, the Log in/out block and any theme calling wp_loginout() show it to
 * anybody who hovers over them. Off by default: a shop's My account page and
 * "log in to reply" under comments are how some sites' visitors do sign in.
 *
 * @param string $link The link HTML.
 * @return string
 */
function lynbro_login_guard_strip_front_link( $link ) {
	if ( ! lynbro_login_guard_option( 'hide_front_links' ) || ! lynbro_login_guard_hiding() ) {
		return $link;
	}
	if ( is_admin() || is_user_logged_in() ) {
		return $link;
	}
	return '';
}
add_filter( 'loginout', 'lynbro_login_guard_strip_front_link', 20 );
add_filter( 'register', 'lynbro_login_guard_strip_front_link', 20 );
