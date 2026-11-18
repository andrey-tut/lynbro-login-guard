<?php
/**
 * The journal screen.
 *
 * Every row says what happened and why, in a sentence, and anything the plugin
 * decided can be undone from the row that shows it. That is the whole design
 * brief: the failures that cost a site owner customers are the ones that
 * happen invisibly.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Render the journal.
 *
 * @return void
 */
function lynbro_login_guard_render_log_page() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to view this page.', 'lynbro-login-guard' ) );
	}

	lynbro_login_guard_handle_log_actions();

	// phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only filters on an administrator screen; each value is sanitised and only narrows a query.
	$event  = isset( $_GET['event'] ) ? sanitize_key( wp_unslash( $_GET['event'] ) ) : 'stopped';
	$search = isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '';
	$paged  = isset( $_GET['paged'] ) ? max( 1, absint( wp_unslash( $_GET['paged'] ) ) ) : 1;
	// phpcs:enable

	$per_page = 25;
	$result   = lynbro_login_guard_log_query(
		array( 'event' => $event, 'search' => $search, 'paged' => $paged, 'per_page' => $per_page )
	);
	$labels = lynbro_login_guard_event_labels();
	$views  = array_merge(
		array( 'stopped' => __( 'What was stopped', 'lynbro-login-guard' ), '' => __( 'Everything', 'lynbro-login-guard' ) ),
		$labels
	);
	?>
	<div class="wrap lynbro-wrap lynbro-lg">
		<h1><?php esc_html_e( 'Login Guard journal', 'lynbro-login-guard' ); ?></h1>
		<?php
		lynbro_login_guard_tabs( 'lynbro-login-guard-log' );
		settings_errors( LYNBRO_LOGIN_GUARD_OPTION );
		?>

		<form method="get" class="lynbro-lg-filters">
			<input type="hidden" name="page" value="lynbro-login-guard-log" />
			<label for="lynbro-lg-filter-event" class="screen-reader-text"><?php esc_html_e( 'Show events', 'lynbro-login-guard' ); ?></label>
			<select name="event" id="lynbro-lg-filter-event">
				<?php foreach ( $views as $value => $label ) : ?>
					<option value="<?php echo esc_attr( (string) $value ); ?>" <?php selected( $event, (string) $value ); ?>>
						<?php echo esc_html( $label ); ?>
					</option>
				<?php endforeach; ?>
			</select>
			<input type="search" name="s" value="<?php echo esc_attr( $search ); ?>"
				placeholder="<?php esc_attr_e( 'Address, username or reason', 'lynbro-login-guard' ); ?>" />
			<?php submit_button( __( 'Filter', 'lynbro-login-guard' ), 'secondary', '', false ); ?>
		</form>

		<form method="post" class="lynbro-lg-bulk">
			<?php wp_nonce_field( 'lynbro_login_guard_log' ); ?>
			<p class="lynbro-tools-row">
				<button type="submit" name="lynbro_lg_action" value="export" class="button">
					<?php esc_html_e( 'Export the journal (CSV)', 'lynbro-login-guard' ); ?>
				</button>
				<button type="submit" name="lynbro_lg_action" value="clear" class="button button-link-delete"
					onclick="return confirm('<?php echo esc_js( __( 'Delete every entry in the journal?', 'lynbro-login-guard' ) ); ?>');">
					<?php esc_html_e( 'Empty the journal', 'lynbro-login-guard' ); ?>
				</button>
			</p>
		</form>

		<?php if ( ! $result['rows'] ) : ?>
			<p class="desc"><?php esc_html_e( 'Nothing here. Either nothing has happened yet, or the filter above is hiding it.', 'lynbro-login-guard' ); ?></p>
		<?php else : ?>
			<table class="widefat striped lynbro-lg-log">
				<thead>
					<tr>
						<th><?php esc_html_e( 'When', 'lynbro-login-guard' ); ?></th>
						<th><?php esc_html_e( 'What happened', 'lynbro-login-guard' ); ?></th>
						<th><?php esc_html_e( 'Who', 'lynbro-login-guard' ); ?></th>
						<th><?php esc_html_e( 'Why', 'lynbro-login-guard' ); ?></th>
						<th></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $result['rows'] as $row ) : ?>
						<tr>
							<td>
								<?php
								echo esc_html(
									wp_date(
										get_option( 'date_format' ) . ' ' . get_option( 'time_format' ),
										strtotime( $row->created_at . ' UTC' )
									)
								);
								?>
							</td>
							<td>
								<span class="lynbro-badge lynbro-lg-<?php echo esc_attr( (string) $row->event ); ?>">
									<?php echo esc_html( isset( $labels[ $row->event ] ) ? $labels[ $row->event ] : $row->event ); ?>
								</span>
							</td>
							<td>
								<?php if ( '' !== $row->username ) : ?>
									<code><?php echo esc_html( (string) $row->username ); ?></code><br />
								<?php endif; ?>
								<?php if ( '' !== $row->ip ) : ?>
									<code><?php echo esc_html( (string) $row->ip ); ?></code>
								<?php endif; ?>
							</td>
							<td>
								<?php echo esc_html( (string) $row->reason ); ?>
								<?php if ( '' !== $row->detail ) : ?>
									<br /><span class="lynbro-muted"><?php echo esc_html( (string) $row->detail ); ?></span>
								<?php endif; ?>
							</td>
							<td><?php lynbro_login_guard_row_actions( $row ); ?></td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>

			<?php
			$pages = (int) ceil( $result['total'] / $per_page );
			if ( $pages > 1 ) {
				echo '<div class="tablenav"><div class="tablenav-pages">';
				echo wp_kses_post(
					paginate_links(
						array(
							'base'      => add_query_arg( 'paged', '%#%' ),
							'format'    => '',
							'current'   => $paged,
							'total'     => $pages,
							'prev_text' => '&laquo;',
							'next_text' => '&raquo;',
						)
					)
				);
				echo '</div></div>';
			}
			?>
		<?php endif; ?>
	</div>
	<?php
}

/**
 * The buttons on one journal row.
 *
 * @param object $row Journal row.
 * @return void
 */
function lynbro_login_guard_row_actions( $row ) {
	$ip       = (string) $row->ip;
	$username = (string) $row->username;

	if ( '' !== $ip && lynbro_login_guard_block_for( 'ip', $ip ) ) {
		lynbro_login_guard_row_button( 'unblock', __( 'Let this address back in', 'lynbro-login-guard' ), array( 'subject_type' => 'ip', 'subject' => $ip ) );
	}
	if ( '' !== $username && lynbro_login_guard_block_for( 'user', $username ) ) {
		lynbro_login_guard_row_button( 'unblock', __( 'Let this username back in', 'lynbro-login-guard' ), array( 'subject_type' => 'user', 'subject' => $username ) );
	}
	if ( '' !== $ip && ! lynbro_login_guard_ip_is_trusted( $ip ) ) {
		lynbro_login_guard_row_button( 'trust', __( 'Never limit this address', 'lynbro-login-guard' ), array( 'subject' => $ip ) );
	}
}

/**
 * One small form, so every action carries its own nonce.
 *
 * @param string               $action Action name.
 * @param string               $label  Button label.
 * @param array<string,string> $fields Hidden fields.
 * @return void
 */
function lynbro_login_guard_row_button( $action, $label, $fields ) {
	echo '<form method="post" class="lynbro-lg-rowform">';
	wp_nonce_field( 'lynbro_login_guard_log' );
	printf( '<input type="hidden" name="lynbro_lg_action" value="%s" />', esc_attr( $action ) );
	foreach ( $fields as $name => $value ) {
		printf( '<input type="hidden" name="%s" value="%s" />', esc_attr( $name ), esc_attr( $value ) );
	}
	printf( '<button type="submit" class="button button-small">%s</button>', esc_html( $label ) );
	echo '</form>';
}

/**
 * Handle the buttons on this screen.
 *
 * @return void
 */
function lynbro_login_guard_handle_log_actions() {
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- the nonce shared by every form on this screen is checked immediately below.
	$action = isset( $_POST['lynbro_lg_action'] ) ? sanitize_key( wp_unslash( $_POST['lynbro_lg_action'] ) ) : '';
	if ( '' === $action ) {
		return;
	}
	check_admin_referer( 'lynbro_login_guard_log' );
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to do that.', 'lynbro-login-guard' ) );
	}

	$subject = isset( $_POST['subject'] ) ? sanitize_text_field( wp_unslash( $_POST['subject'] ) ) : '';
	$type    = isset( $_POST['subject_type'] ) ? sanitize_key( wp_unslash( $_POST['subject_type'] ) ) : 'ip';

	switch ( $action ) {
		case 'unblock':
			lynbro_login_guard_unblock( $type, $subject );
			lynbro_login_guard_notice(
				sprintf(
					/* translators: %s: the address or username that was let back in. */
					__( '%s can sign in again, and the failures that caused the block have been forgotten.', 'lynbro-login-guard' ),
					$subject
				)
			);
			break;

		case 'trust':
			lynbro_login_guard_trust_ip( $subject );
			lynbro_login_guard_notice(
				sprintf(
					/* translators: %s: the address that was added to the allow list. */
					__( '%s is on the allow list now and will never be limited. You can take it off again in the settings.', 'lynbro-login-guard' ),
					$subject
				)
			);
			break;

		case 'clear':
			lynbro_login_guard_log_truncate();
			lynbro_login_guard_notice( __( 'The journal is empty. Lockouts that were already running are unaffected.', 'lynbro-login-guard' ) );
			break;

		case 'export':
			lynbro_login_guard_send_csv();
			break;
	}
}

/**
 * Add an address to the allow list, keeping the list tidy.
 *
 * @param string $ip Address.
 * @return void
 */
function lynbro_login_guard_trust_ip( $ip ) {
	if ( '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
		return;
	}
	$options = lynbro_login_guard_options();
	$list    = lynbro_login_guard_lines( $options['ip_allowlist'] );
	if ( in_array( strtolower( $ip ), $list, true ) ) {
		return;
	}
	$list[]                  = $ip;
	$options['ip_allowlist'] = implode( "\n", $list );
	update_option( LYNBRO_LOGIN_GUARD_OPTION, $options );
	lynbro_login_guard_flush_options_cache();

	lynbro_login_guard_unblock( 'ip', $ip );
}

/**
 * Stream the journal as a CSV download.
 *
 * @return void
 */
function lynbro_login_guard_send_csv() {
	$csv = lynbro_login_guard_log_csv();
	nocache_headers();
	header( 'Content-Type: text/csv; charset=utf-8' );
	header( 'Content-Disposition: attachment; filename=lynbro-login-guard-' . gmdate( 'Ymd' ) . '.csv' );
	echo $csv; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- a CSV body, already quoted and formula-guarded by lynbro_login_guard_log_csv(); escaping it for HTML would corrupt the file.
	exit;
}

/**
 * Say something on the screen, using WordPress's own settings notices.
 *
 * @param string $message What to say.
 * @return void
 */
function lynbro_login_guard_notice( $message ) {
	add_settings_error( LYNBRO_LOGIN_GUARD_OPTION, 'lynbro_login_guard_done', $message, 'success' );
}
