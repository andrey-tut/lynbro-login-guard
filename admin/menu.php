<?php
/**
 * Admin menu and the furniture shared by our screens.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Register our pages under the shared Lynbro menu.
 *
 * @return void
 */
function lynbro_login_guard_admin_menu() {
	Lynbro_Admin_Menu::add(
		array(
			'slug'       => 'lynbro-login-guard',
			'page_title' => __( 'Login Guard', 'lynbro-login-guard' ),
			'menu_title' => __( 'Login Guard', 'lynbro-login-guard' ),
			'capability' => 'manage_options',
			'callback'   => 'lynbro_login_guard_render_dashboard',
		)
	);
	Lynbro_Admin_Menu::add(
		array(
			'slug'       => 'lynbro-login-guard-settings',
			'page_title' => __( 'Login Guard settings', 'lynbro-login-guard' ),
			'menu_title' => __( 'Login Guard settings', 'lynbro-login-guard' ),
			'capability' => 'manage_options',
			'callback'   => 'lynbro_login_guard_render_settings',
			'hidden'     => true,
		)
	);
	Lynbro_Admin_Menu::add(
		array(
			'slug'       => 'lynbro-login-guard-log',
			'page_title' => __( 'Login Guard journal', 'lynbro-login-guard' ),
			'menu_title' => __( 'Login Guard journal', 'lynbro-login-guard' ),
			'capability' => 'manage_options',
			'callback'   => 'lynbro_login_guard_render_log_page',
			'hidden'     => true,
		)
	);
}
add_action( 'admin_menu', 'lynbro_login_guard_admin_menu', 20 );

/**
 * The tab strip shared by our screens.
 *
 * @param string $current Slug of the active page.
 * @return void
 */
function lynbro_login_guard_tabs( $current ) {
	$tabs = array(
		'lynbro-login-guard'          => __( 'Overview', 'lynbro-login-guard' ),
		'lynbro-login-guard-settings' => __( 'Settings', 'lynbro-login-guard' ),
		'lynbro-login-guard-log'      => __( 'Journal', 'lynbro-login-guard' ),
	);
	echo '<nav class="nav-tab-wrapper lynbro-tabs">';
	foreach ( $tabs as $slug => $label ) {
		printf(
			'<a href="%s" class="nav-tab%s">%s</a>',
			esc_url( admin_url( 'admin.php?page=' . $slug ) ),
			$slug === $current ? ' nav-tab-active' : '',
			esc_html( $label )
		);
	}
	echo '</nav>';
}

/**
 * Our own stylesheet, after the shared shell's.
 *
 * The dependency has to be worked out rather than declared, and the reason is
 * worth spelling out because the obvious version of this function is broken.
 *
 * The shared shell registers its stylesheet as 'lynbro-core-admin', but only on
 * screens whose hook contains "lynbro". Two of our screens — the profile and
 * user-edit pages, where two-factor is set up — do not. Naming a handle that
 * WordPress does not know about is not an error and raises nothing: it simply
 * declines to print the stylesheet, so the screen renders with none of its own
 * styling at all. Copying the sibling plugins' one-line dependency here would
 * therefore have left the two-factor panel bare, on exactly the screen that
 * matters most. Verified on the live site before writing this.
 *
 * So: name the handle when it exists, and on the profile screens put the
 * elected shell copy in place first so that it does.
 *
 * @param string $hook Current admin page hook.
 * @return void
 */
function lynbro_login_guard_admin_assets( $hook ) {
	$hook = (string) $hook;
	$ours = false !== strpos( $hook, 'lynbro-login-guard' )
		|| in_array( $hook, array( 'profile.php', 'user-edit.php' ), true );
	if ( ! $ours ) {
		return;
	}

	if ( ! lynbro_login_guard_shell_style_known() ) {
		lynbro_login_guard_enqueue_shell_style();
	}

	wp_enqueue_style(
		'lynbro-login-guard-admin',
		LYNBRO_LOGIN_GUARD_URL . 'admin/login-guard-admin.css',
		lynbro_login_guard_shell_style_known() ? array( 'lynbro-core-admin' ) : array(),
		lynbro_login_guard_asset_ver( 'admin/login-guard-admin.css' )
	);
}
add_action( 'admin_enqueue_scripts', 'lynbro_login_guard_admin_assets', 20 );

/**
 * Is the shared shell's stylesheet something WordPress can be pointed at?
 *
 * @return bool
 */
function lynbro_login_guard_shell_style_known() {
	return wp_style_is( 'lynbro-core-admin', 'enqueued' )
		|| wp_style_is( 'lynbro-core-admin', 'registered' );
}

/**
 * Put the shared shell's stylesheet on a screen the shell itself skips.
 *
 * The copy used is whichever one won the version election, which is not
 * necessarily ours: every Lynbro plugin ships the same shell and only the
 * newest of them is loaded. Enqueueing our own copy regardless would put a
 * second, older stylesheet on the page.
 *
 * @return void
 */
function lynbro_login_guard_enqueue_shell_style() {
	$core = '';
	if ( class_exists( 'Lynbro_Core_Versions' ) ) {
		$core = (string) Lynbro_Core_Versions::instance()->latest_version_file();
	}
	if ( '' === $core ) {
		$core = LYNBRO_LOGIN_GUARD_DIR . 'includes/lynbro-core/lynbro-core.php';
	}

	$css = dirname( $core ) . '/lynbro-admin.css';
	if ( ! is_readable( $css ) ) {
		return;
	}
	wp_enqueue_style(
		'lynbro-core-admin',
		plugin_dir_url( $core ) . 'lynbro-admin.css',
		array(),
		(string) filemtime( $css )
	);
}

/**
 * A short, plain sentence about what the plugin is doing right now.
 *
 * Used at the top of every one of our screens, so that "what state is this
 * site in?" never needs more than a glance.
 *
 * @return array<int,array{tone:string,text:string}>
 */
function lynbro_login_guard_status_lines() {
	$lines = array();

	if ( lynbro_login_guard_disabled() ) {
		$lines[] = array(
			'tone' => 'warn',
			'text' => sprintf(
				/* translators: %s: the wp-config.php line that switches the plugin off. */
				__( 'Every guard is switched off, because %s is in your wp-config.php. Your settings are untouched — take that line out and they come straight back.', 'lynbro-login-guard' ),
				lynbro_login_guard_escape_hatch_line()
			),
		);
		return $lines;
	}

	$lines[] = lynbro_login_guard_hiding()
		? array(
			'tone' => 'ok',
			/* translators: %s: the current sign-in address. */
			'text' => sprintf( __( 'The sign-in page answers at %s. wp-login.php does not show the form.', 'lynbro-login-guard' ), lynbro_login_guard_login_url() ),
		)
		: array(
			'tone' => 'info',
			/* translators: %s: the default sign-in address. */
			'text' => sprintf( __( 'The sign-in page is at its usual address, %s. Moving it is switched off.', 'lynbro-login-guard' ), site_url( 'wp-login.php' ) ),
		);

	$lines[] = lynbro_login_guard_option( 'limit_attempts' )
		? array(
			'tone' => 'ok',
			'text' => sprintf(
				/* translators: 1: number of attempts, 2: window in minutes, 3: lockout length in minutes. */
				__( 'After %1$d failed sign-ins from one address within %2$d minutes, that address waits %3$d minutes.', 'lynbro-login-guard' ),
				(int) lynbro_login_guard_option( 'ip_max' ),
				(int) lynbro_login_guard_option( 'ip_window_minutes' ),
				(int) lynbro_login_guard_option( 'lockout_minutes' )
			),
		)
		: array(
			'tone' => 'warn',
			'text' => __( 'Failed sign-ins are not being limited. Anyone can guess passwords as fast as your server will answer.', 'lynbro-login-guard' ),
		);

	$hint = lynbro_login_guard_proxy_hint();
	if ( 'cloudflare' === $hint ) {
		$lines[] = array(
			'tone' => 'warn',
			'text' => __( 'This site is behind Cloudflare, so every visitor reaches it from a Cloudflare address. Until you choose Cloudflare under Settings → "Where a visitor\'s address comes from", one bot hitting the limit locks out everybody who shares that edge.', 'lynbro-login-guard' ),
		);
	} elseif ( 'private' === $hint && lynbro_login_guard_option( 'limit_attempts' ) ) {
		$lines[] = array(
			'tone' => 'warn',
			/* translators: %s: the private address requests arrive from. */
			'text' => sprintf( __( 'Requests reach WordPress from %s, a private address — usually a proxy or load balancer in front of the site. If that is so, name it under Settings → "Your proxy"; otherwise all visitors share one limit.', 'lynbro-login-guard' ), lynbro_login_guard_remote_addr() ),
		);
	}

	if ( lynbro_login_guard_wps_active() ) {
		$lines[] = array(
			'tone' => 'warn',
			'text' => __( 'WPS Hide Login is active as well. Two plugins moving the same page take turns answering it — deactivate WPS Hide Login once you have copied its address here.', 'lynbro-login-guard' ),
		);
	}

	$lla = lynbro_login_guard_lla_active();
	if ( '' !== $lla && lynbro_login_guard_option( 'limit_attempts' ) ) {
		$lines[] = array(
			'tone' => 'warn',
			/* translators: %s: plugin name, "Limit Login Attempts" or "Limit Login Attempts Reloaded". */
			'text' => sprintf( __( '%s is active as well, so every failed sign-in is counted by both and visitors are locked out sooner than either plugin says. Copy its settings here, then deactivate it.', 'lynbro-login-guard' ), $lla ),
		);
	}

	$note = lynbro_login_guard_antispam_note();
	if ( '' !== $note ) {
		$lines[] = array( 'tone' => 'info', 'text' => $note );
	}

	return $lines;
}

/**
 * Print the status lines.
 *
 * @return void
 */
function lynbro_login_guard_print_status() {
	echo '<ul class="lynbro-lg-status">';
	foreach ( lynbro_login_guard_status_lines() as $line ) {
		printf(
			'<li class="tone-%s">%s</li>',
			esc_attr( $line['tone'] ),
			esc_html( $line['text'] )
		);
	}
	echo '</ul>';
}
