<?php
/**
 * The settings screen.
 *
 * Grouped the way a site owner thinks about the problem — where the door is,
 * how many wrong keys before you wait, who has to show a second one — rather
 * than the way the code is laid out. Every switch that can cost somebody
 * access says so next to itself, in a sentence, before it is switched.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Register the setting.
 *
 * @return void
 */
function lynbro_login_guard_register_settings() {
	register_setting(
		'lynbro_login_guard',
		LYNBRO_LOGIN_GUARD_OPTION,
		array(
			'type'              => 'array',
			'sanitize_callback' => 'lynbro_login_guard_sanitize_options',
			'default'           => lynbro_login_guard_default_options(),
		)
	);
	if ( function_exists( 'lynbro_tools_register_keys' ) ) {
		lynbro_tools_register_keys( 'lynbro-login-guard', array( LYNBRO_LOGIN_GUARD_OPTION ) );
		lynbro_tools_register_keys( 'lynbro-login-guard-settings', array( LYNBRO_LOGIN_GUARD_OPTION ) );
	}
}
add_action( 'admin_init', 'lynbro_login_guard_register_settings' );

/**
 * A checkbox bound to one setting.
 *
 * @param string $key   Setting key.
 * @param string $label Label text.
 * @param string $help  Optional explanation.
 * @return void
 */
function lynbro_login_guard_checkbox( $key, $label, $help = '' ) {
	$options = lynbro_login_guard_options();
	printf(
		'<p><label><input type="checkbox" name="%1$s[%2$s]" value="1" %3$s /> %4$s</label>%5$s</p>',
		esc_attr( LYNBRO_LOGIN_GUARD_OPTION ),
		esc_attr( $key ),
		checked( ! empty( $options[ $key ] ), true, false ),
		esc_html( $label ),
		$help ? '<br /><span class="description">' . esc_html( $help ) . '</span>' : ''
	);
}

/**
 * A number input bound to one setting.
 *
 * @param string $key    Setting key.
 * @param string $label  Label text.
 * @param int    $min    Minimum.
 * @param int    $max    Maximum.
 * @param string $suffix Unit shown after the field.
 * @return void
 */
function lynbro_login_guard_number( $key, $label, $min = 0, $max = 100, $suffix = '' ) {
	$options = lynbro_login_guard_options();
	printf(
		'<p><label>%1$s <input type="number" name="%2$s[%3$s]" value="%4$s" min="%5$d" max="%6$d" class="small-text" /> %7$s</label></p>',
		esc_html( $label ),
		esc_attr( LYNBRO_LOGIN_GUARD_OPTION ),
		esc_attr( $key ),
		esc_attr( (string) ( isset( $options[ $key ] ) ? $options[ $key ] : 0 ) ),
		(int) $min,
		(int) $max,
		esc_html( $suffix )
	);
}

/**
 * A textarea bound to one list setting.
 *
 * @param string $key   Setting key.
 * @param string $label Label text.
 * @param string $help  Explanation.
 * @return void
 */
function lynbro_login_guard_textarea( $key, $label, $help = '' ) {
	$options = lynbro_login_guard_options();
	printf(
		'<p><label for="lynbro-lg-%2$s"><strong>%1$s</strong></label><br />'
		. '<textarea id="lynbro-lg-%2$s" name="%3$s[%2$s]" rows="5" class="large-text code">%4$s</textarea>'
		. '%5$s</p>',
		esc_html( $label ),
		esc_attr( $key ),
		esc_attr( LYNBRO_LOGIN_GUARD_OPTION ),
		esc_textarea( (string) ( isset( $options[ $key ] ) ? $options[ $key ] : '' ) ),
		$help ? '<span class="description">' . esc_html( $help ) . '</span>' : ''
	);
}

/**
 * A set of radio buttons bound to one setting.
 *
 * @param string                $key     Setting key.
 * @param string                $label   Group label.
 * @param array<string,string>  $choices value => label.
 * @param array<string,string>  $notes   value => explanation.
 * @return void
 */
function lynbro_login_guard_radios( $key, $label, $choices, $notes = array() ) {
	$options = lynbro_login_guard_options();
	$current = isset( $options[ $key ] ) ? (string) $options[ $key ] : '';
	echo '<fieldset class="lynbro-lg-radios"><legend><strong>' . esc_html( $label ) . '</strong></legend>';
	foreach ( $choices as $value => $text ) {
		printf(
			'<p><label><input type="radio" name="%1$s[%2$s]" value="%3$s" %4$s /> %5$s</label>%6$s</p>',
			esc_attr( LYNBRO_LOGIN_GUARD_OPTION ),
			esc_attr( $key ),
			esc_attr( $value ),
			checked( $current, (string) $value, false ),
			esc_html( $text ),
			isset( $notes[ $value ] ) ? '<br /><span class="description">' . esc_html( $notes[ $value ] ) . '</span>' : ''
		);
	}
	echo '</fieldset>';
}

/**
 * Render the settings screen.
 *
 * @return void
 */
function lynbro_login_guard_render_settings() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to view this page.', 'lynbro-login-guard' ) );
	}
	$options = lynbro_login_guard_options();
	$signal  = lynbro_login_guard_country_signal();
	$network = is_network_admin();
	?>
	<div class="wrap lynbro-wrap lynbro-lg">
		<h1><?php echo esc_html( $network ? __( 'Login Guard settings for the network', 'lynbro-login-guard' ) : __( 'Login Guard settings', 'lynbro-login-guard' ) ); ?></h1>
		<?php
		if ( ! $network ) {
			lynbro_login_guard_tabs( 'lynbro-login-guard-settings' );
		}
		// A custom admin page does not get options.php's notices on its own:
		// without this, "Settings saved" and every refusal with its reason (a
		// login address a page already owns, a proxy nobody named) vanish.
		settings_errors();
		if ( $network ) {
			echo '<p class="description">' . esc_html__( 'These settings protect every site of the network that has no settings of its own — including sites created later.', 'lynbro-login-guard' ) . '</p>';
		} else {
			lynbro_login_guard_print_status();
		}
		if ( lynbro_login_guard_print_network_notice() ) {
			echo '</div>';
			return;
		}
		?>

		<?php if ( $network ) : ?>
		<form method="post" action="<?php echo esc_url( network_admin_url( 'edit.php?action=lynbro_login_guard_network' ) ); ?>">
			<?php wp_nonce_field( 'lynbro_login_guard_network' ); ?>
		<?php else : ?>
		<form method="post" action="options.php">
			<?php settings_fields( 'lynbro_login_guard' ); ?>
		<?php endif; ?>

			<h2><?php esc_html_e( 'Where the sign-in page lives', 'lynbro-login-guard' ); ?></h2>
			<p class="description">
				<?php esc_html_e( 'Moving the page stops the automated traffic that only ever knocks on wp-login.php. It is not a lock — anybody who learns the new address can still knock — so treat it as one layer, with the attempt limit below doing the actual work.', 'lynbro-login-guard' ); ?>
			</p>
			<?php
			lynbro_login_guard_checkbox(
				'hide_login',
				__( 'Move the sign-in page', 'lynbro-login-guard' ),
				__( 'The new address is e-mailed to you and shown on the Overview tab.', 'lynbro-login-guard' )
			);
			?>
			<p>
				<label for="lynbro-lg-slug"><strong><?php esc_html_e( 'New address', 'lynbro-login-guard' ); ?></strong></label><br />
				<code><?php echo esc_html( trailingslashit( home_url( '/' ) ) ); ?></code>
				<input type="text" id="lynbro-lg-slug" class="regular-text"
					name="<?php echo esc_attr( LYNBRO_LOGIN_GUARD_OPTION ); ?>[login_slug]"
					value="<?php echo esc_attr( (string) $options['login_slug'] ); ?>"
					placeholder="indgang" />
				<br />
				<span class="description">
					<?php esc_html_e( 'Lower-case letters, numbers and hyphens. If a page, post, category or tag already uses that address, the setting is refused and says so — a login page hiding behind an existing page is the most common way this feature turns into a 404.', 'lynbro-login-guard' ); ?>
				</span>
			</p>

			<?php
			lynbro_login_guard_radios(
				'hidden_behaviour',
				__( 'What somebody gets at the old wp-login.php address', 'lynbro-login-guard' ),
				array(
					'404'    => __( 'Your theme&#8217;s own 404 page', 'lynbro-login-guard' ),
					'home'   => __( 'The front page', 'lynbro-login-guard' ),
					'custom' => __( 'An address you choose', 'lynbro-login-guard' ),
				),
				array(
					'404'  => __( 'Looks exactly like any other address that does not exist, which is the point.', 'lynbro-login-guard' ),
					'home' => __( 'Friendlier, but tells a visitor that something is there.', 'lynbro-login-guard' ),
				)
			);
			?>
			<p>
				<label for="lynbro-lg-redirect"><?php esc_html_e( 'Address to send them to', 'lynbro-login-guard' ); ?></label><br />
				<input type="url" id="lynbro-lg-redirect" class="regular-text"
					name="<?php echo esc_attr( LYNBRO_LOGIN_GUARD_OPTION ); ?>[hidden_redirect_url]"
					value="<?php echo esc_attr( (string) $options['hidden_redirect_url'] ); ?>"
					placeholder="https://example.dk/kontakt/" />
			</p>

			<?php
			lynbro_login_guard_radios(
				'admin_behaviour',
				__( 'What a signed-out visitor gets at /wp-admin/', 'lynbro-login-guard' ),
				array(
					'404'   => __( 'The same 404 as the old sign-in address', 'lynbro-login-guard' ),
					'login' => __( 'The sign-in page, remembering where they were going', 'lynbro-login-guard' ),
				),
				array(
					'404'   => __( 'Nothing gives the new address away. The page they were trying to reach is not remembered, because there is nowhere safe to remember it to.', 'lynbro-login-guard' ),
					'login' => __( 'More convenient: the link they clicked still works after signing in. But anybody who opens /wp-admin/ is shown the new address in their own address bar.', 'lynbro-login-guard' ),
				)
			);

			lynbro_login_guard_checkbox(
				'email_on_change',
				__( 'E-mail the address to the site administrator whenever it changes', 'lynbro-login-guard' ),
				__( 'Sent from your own site, through your own mail setup, to the address in Settings → General. Nothing is sent to us.', 'lynbro-login-guard' )
			);
			lynbro_login_guard_checkbox(
				'hide_front_links',
				__( 'Take the "Log in" and "Register" links off public pages for visitors', 'lynbro-login-guard' ),
				__( 'Those links point at the new address, so anyone hovering over them reads it. Leave this off if visitors sign in from your pages — a shop\'s My account page, "log in to reply" under comments.', 'lynbro-login-guard' )
			);
			?>

			<h2><?php esc_html_e( 'Failed sign-ins', 'lynbro-login-guard' ); ?></h2>
			<p class="description">
				<?php esc_html_e( 'Two counters, answering two different questions. The first notices one machine working through passwords. The second notices one account being tried from everywhere at once, which the first cannot see.', 'lynbro-login-guard' ); ?>
			</p>
			<?php
			lynbro_login_guard_checkbox( 'limit_attempts', __( 'Limit failed sign-ins', 'lynbro-login-guard' ) );
			lynbro_login_guard_number( 'ip_max', __( 'Failures from one address:', 'lynbro-login-guard' ), 1, 1000, __( 'attempts', 'lynbro-login-guard' ) );
			lynbro_login_guard_number( 'ip_window_minutes', __( 'counted over:', 'lynbro-login-guard' ), 1, 1440, __( 'minutes', 'lynbro-login-guard' ) );
			lynbro_login_guard_number( 'user_max', __( 'Failures for one username:', 'lynbro-login-guard' ), 1, 1000, __( 'attempts', 'lynbro-login-guard' ) );
			lynbro_login_guard_number( 'user_window_minutes', __( 'counted over:', 'lynbro-login-guard' ), 1, 10080, __( 'minutes', 'lynbro-login-guard' ) );
			lynbro_login_guard_number( 'lockout_minutes', __( 'Then wait:', 'lynbro-login-guard' ), 1, 10080, __( 'minutes', 'lynbro-login-guard' ) );
			lynbro_login_guard_checkbox(
				'lockout_escalate',
				__( 'Double the wait each time the same address comes back', 'lynbro-login-guard' ),
				__( 'A person who mistypes their password twice is not affected. Something that keeps coming back waits longer each time.', 'lynbro-login-guard' )
			);
			lynbro_login_guard_number( 'lockout_max_minutes', __( 'but never longer than:', 'lynbro-login-guard' ), 1, 43200, __( 'minutes', 'lynbro-login-guard' ) );
			?>
			<p class="description">
				<?php esc_html_e( 'Every lockout ends by itself. There is no permanent ban here, and there is not going to be one: a plugin that can put you outside your own site forever has stopped being a security tool.', 'lynbro-login-guard' ); ?>
			</p>

			<?php
			lynbro_login_guard_textarea(
				'ip_allowlist',
				__( 'Addresses that are never limited', 'lynbro-login-guard' ),
				__( 'One per line. A single address, or a range in CIDR form such as 203.0.113.0/24. Your office, so a bad afternoon never locks the whole team out.', 'lynbro-login-guard' )
			);
			lynbro_login_guard_textarea(
				'ip_denylist',
				__( 'Addresses that may never sign in', 'lynbro-login-guard' ),
				__( 'One per line, same format. These are refused before the password is even looked at.', 'lynbro-login-guard' )
			);
			lynbro_login_guard_ip_source_field();
			?>

			<h2><?php esc_html_e( 'Two-factor sign-in', 'lynbro-login-guard' ); ?></h2>
			<?php
			lynbro_login_guard_checkbox(
				'twofactor',
				__( 'Offer two-factor sign-in with an authenticator app', 'lynbro-login-guard' ),
				__( 'Each person turns it on from their own profile. Codes are worked out on your server and in their app — nothing is sent anywhere.', 'lynbro-login-guard' )
			);
			lynbro_login_guard_roles_field();
			lynbro_login_guard_number(
				'twofactor_window',
				__( 'Accept codes this many steps either side of now:', 'lynbro-login-guard' ),
				0,
				10,
				__( '× 30 seconds', 'lynbro-login-guard' )
			);
			?>
			<p class="description">
				<?php esc_html_e( 'One step allows for a phone clock that is up to half a minute out. Raise it only if people report codes being refused; every extra step is one more code an attacker could guess.', 'lynbro-login-guard' ); ?>
			</p>

			<h2><?php esc_html_e( 'What the sign-in page gives away', 'lynbro-login-guard' ); ?></h2>
			<?php
			lynbro_login_guard_checkbox(
				'uniform_errors',
				__( 'Say the same thing whether the username or the password was wrong', 'lynbro-login-guard' ),
				__( 'WordPress normally says "unknown username", which tells a stranger which accounts exist. This also stops the lost-password form confirming an address.', 'lynbro-login-guard' )
			);
			lynbro_login_guard_checkbox(
				'block_author_scan',
				__( 'Ignore /?author=1 and the rest', 'lynbro-login-guard' ),
				__( 'That address quietly redirects to an author page and hands over the username. Visitors are sent to the front page instead.', 'lynbro-login-guard' )
			);
			lynbro_login_guard_checkbox(
				'block_rest_users',
				__( 'Do not list users over the REST API to strangers', 'lynbro-login-guard' ),
				__( 'Off by default: some themes and block patterns read that list, and breaking a site to hide a set of display names is rarely worth it.', 'lynbro-login-guard' )
			);
			lynbro_login_guard_checkbox(
				'disable_xmlrpc',
				__( 'Switch XML-RPC off', 'lynbro-login-guard' ),
				__( 'Off by default: the WordPress mobile apps, Jetpack and several publishing tools need it. If you use none of them, switching it off closes the one sign-in route that never sees this plugin.', 'lynbro-login-guard' )
			);
			lynbro_login_guard_checkbox(
				'block_usernames',
				__( 'Refuse the usernames below outright', 'lynbro-login-guard' ),
				__( 'A name on this list that turns out to belong to a real administrator is always let through anyway — that is almost certainly your own account, and the list is not worth locking you out for.', 'lynbro-login-guard' )
			);
			lynbro_login_guard_textarea( 'blocked_usernames', __( 'Usernames that never sign in here', 'lynbro-login-guard' ), __( 'One per line.', 'lynbro-login-guard' ) );
			?>

			<h2><?php esc_html_e( 'Countries', 'lynbro-login-guard' ); ?></h2>
			<p class="description">
				<?php
				if ( '' !== $signal['key'] ) {
					printf(
						/* translators: 1: name of the country signal, 2: the two-letter code it reports for this request. */
						esc_html__( 'Your server is telling WordPress the country for each request, through %1$s. It says this request came from %2$s.', 'lynbro-login-guard' ),
						esc_html( $signal['name'] ),
						esc_html( $signal['value'] )
					);
				} else {
					esc_html_e( 'Your server is not telling WordPress which country a request came from, so this cannot do anything yet. There is no address database in this plugin and no lookup service behind it: either something in front of WordPress — Cloudflare, a CDN, mod_geoip — works the country out, or nobody does.', 'lynbro-login-guard' );
				}
				?>
			</p>
			<?php
			lynbro_login_guard_radios(
				'country_mode',
				__( 'Country rule', 'lynbro-login-guard' ),
				array(
					'off'   => __( 'Off', 'lynbro-login-guard' ),
					'allow' => __( 'Only the countries listed below may sign in', 'lynbro-login-guard' ),
					'deny'  => __( 'The countries listed below may not sign in', 'lynbro-login-guard' ),
				)
			);
			lynbro_login_guard_textarea(
				'country_list',
				__( 'Country codes', 'lynbro-login-guard' ),
				__( 'Two letters each, for example DK. One per line or separated by commas.', 'lynbro-login-guard' )
			);
			?>
			<p class="description">
				<?php esc_html_e( 'Worth knowing before you rely on this: a country header is only trustworthy when something in front of WordPress sets it and strips whatever the visitor sent. On a site that is not behind such a thing, anybody can claim any country. A request whose country is unknown is always let through, so that the day the header stops arriving, you can still sign in.', 'lynbro-login-guard' ); ?>
			</p>

			<h2><?php esc_html_e( 'The journal', 'lynbro-login-guard' ); ?></h2>
			<?php
			lynbro_login_guard_checkbox( 'log_enabled', __( 'Keep a journal of sign-in events', 'lynbro-login-guard' ) );
			lynbro_login_guard_checkbox( 'log_success', __( 'Record successful sign-ins too', 'lynbro-login-guard' ), __( 'Useful as a record of who signed in and when; it does make the journal longer.', 'lynbro-login-guard' ) );
			lynbro_login_guard_checkbox( 'store_ip', __( 'Store the visitor&#8217;s address', 'lynbro-login-guard' ), __( 'Switching this off leaves the counters working for the current request but empties the address column, so you can no longer see where attempts came from.', 'lynbro-login-guard' ) );
			lynbro_login_guard_number( 'log_retention_days', __( 'Delete entries after', 'lynbro-login-guard' ), 1, 3650, __( 'days', 'lynbro-login-guard' ) );
			?>

			<?php submit_button(); ?>
		</form>
	</div>
	<?php
}

/**
 * Which roles must use two-factor.
 *
 * @return void
 */
function lynbro_login_guard_roles_field() {
	$selected = lynbro_login_guard_2fa_required_roles();
	$roles    = function_exists( 'wp_roles' ) ? wp_roles()->get_names() : array();
	if ( ! $roles ) {
		return;
	}
	echo '<fieldset class="lynbro-lg-radios"><legend><strong>' . esc_html__( 'Roles that must use it', 'lynbro-login-guard' ) . '</strong></legend>';
	foreach ( $roles as $slug => $name ) {
		printf(
			'<label class="lynbro-lg-inline"><input type="checkbox" name="%1$s[twofactor_roles][]" value="%2$s" %3$s /> %4$s</label> ',
			esc_attr( LYNBRO_LOGIN_GUARD_OPTION ),
			esc_attr( $slug ),
			checked( in_array( $slug, $selected, true ), true, false ),
			esc_html( translate_user_role( $name ) )
		);
	}
	echo '<p class="description">' . esc_html__( 'Somebody in one of these roles who has not set it up is taken to their profile after signing in, not refused. Refusing would lock out every account the moment you ticked the box, including yours.', 'lynbro-login-guard' ) . '</p>';
	echo '</fieldset>';
}

/**
 * Where the visitor's address comes from.
 *
 * @return void
 */
function lynbro_login_guard_ip_source_field() {
	$options = lynbro_login_guard_options();
	$remote  = lynbro_login_guard_remote_addr();
	lynbro_login_guard_radios(
		'ip_source',
		__( 'Where a visitor\'s address comes from', 'lynbro-login-guard' ),
		array(
			'remote'     => __( 'The connection itself (most sites)', 'lynbro-login-guard' ),
			'cloudflare' => __( 'Cloudflare', 'lynbro-login-guard' ),
			'proxy'      => __( 'Your proxy or load balancer', 'lynbro-login-guard' ),
		),
		array(
			'remote'     => __( 'Nothing a visitor sends can change it, which is why it is the default.', 'lynbro-login-guard' ),
			'cloudflare' => __( 'Reads CF-Connecting-IP, but only when the request really came from Cloudflare\'s own network. From anywhere else the header is ignored.', 'lynbro-login-guard' ),
			'proxy'      => __( 'Reads the header below, but only when the request came from one of the proxy addresses below.', 'lynbro-login-guard' ),
		)
	);
	lynbro_login_guard_textarea(
		'trusted_proxies',
		__( 'Your proxy', 'lynbro-login-guard' ),
		__( 'One address or CIDR range per line — the machines in front of this site, never a visitor.', 'lynbro-login-guard' )
	);
	printf(
		'<p><label>%1$s <input type="text" class="regular-text code" name="%2$s[proxy_header]" value="%3$s" /></label></p>',
		esc_html__( 'Header your proxy sets:', 'lynbro-login-guard' ),
		esc_attr( LYNBRO_LOGIN_GUARD_OPTION ),
		esc_attr( (string) $options['proxy_header'] )
	);
	printf(
		'<p class="description">%s</p>',
		esc_html(
			sprintf(
				/* translators: 1: the address this request arrived from, 2: the visitor address the plugin uses. */
				__( 'This page reached your server from %1$s; the plugin counts you as %2$s.', 'lynbro-login-guard' ),
				'' === $remote ? '?' : $remote,
				'' === lynbro_login_guard_client_ip() ? '?' : lynbro_login_guard_client_ip()
			)
		)
	);
}
