<?php
// Exit if accessed directly.
if ( ! defined( 'ABSPATH' ) ) exit;

// ============================================================
// Register settings
// ============================================================

add_action( 'admin_init', function() {
    register_setting(
        'riffraff_settings_group',
        'riffraff_options',
        [
            'type'              => 'array',
            'sanitize_callback' => 'riffraff_sanitize_options',
            'default'           => [],
        ]
    );
} );

function riffraff_sanitize_options( $input ): array {
    if ( ! is_array( $input ) || empty( $input ) ) {
        return riffraff_get_options();
    }

    $checkbox_keys = [
        'rest_users_enabled',
        'block_sitemap_users',
        'vague_login_error',
        'block_author_query',
        'clean_oembed',
        'disable_xmlrpc',
        'hide_wp_version',
        'hide_rest_index',
        'block_comment_emails',
    ];

    $output = [];
    foreach ( $checkbox_keys as $key ) {
        $output[ $key ] = ! empty( $input[ $key ] ) ? 1 : 0;
    }

    $allowed_modes = [ 'auth', 'endpoint', 'both' ];
    $output['rest_users_mode'] = in_array( $input['rest_users_mode'] ?? '', $allowed_modes, true )
        ? $input['rest_users_mode']
        : 'both';

    return $output;
}

// ============================================================
// Register admin menu
// ============================================================

add_action( 'admin_menu', function() {
    add_options_page(
        __( 'Robert Forbids Riffraff', 'riffraff' ),
        __( 'Riffraff', 'riffraff' ),
        'manage_options',
        'riffraff',
        'riffraff_render_admin_page'
    );
} );

// ============================================================
// Render admin page
// ============================================================

function riffraff_render_admin_page(): void {
    if ( ! current_user_can( 'manage_options' ) ) return;

    $options = riffraff_get_options();

    $groups = [
        'User enumeration' => [
            'rest_users_mode' => [
                'label'       => __( 'Block REST API user endpoint', 'riffraff' ),
                'description' => __( 'Controls how <code>/wp/v2/users</code> is blocked for unauthenticated visitors. <strong>Auth layer</strong> blocks access via the REST authentication filter. <strong>Remove routes</strong> unregisters the endpoints entirely. <strong>Both</strong> applies both methods for maximum coverage.', 'riffraff' ),
                'risk'        => 'high',
                'new'         => false,
                'type'        => 'select',
                'enabled_key' => 'rest_users_enabled',
                'options'     => [
                    'auth'     => __( 'Auth layer only', 'riffraff' ),
                    'endpoint' => __( 'Remove routes only', 'riffraff' ),
                    'both'     => __( 'Both (recommended)', 'riffraff' ),
                ],
            ],
            'block_sitemap_users' => [
                'label'       => __( 'Remove users from XML sitemap', 'riffraff' ),
                'description' => __( 'Prevents WordPress from including author archive URLs in the sitemap, which would otherwise expose all author slugs (and thus usernames).', 'riffraff' ),
                'risk'        => 'medium',
                'new'         => false,
            ],
            'block_author_query' => [
                'label'       => __( 'Block <code>?author=1</code> enumeration', 'riffraff' ),
                'description' => __( 'Blocks requests with a numeric <code>author</code> query parameter. Attackers use <code>?author=1</code>, <code>?author=2</code>, etc. to discover usernames via redirects.', 'riffraff' ),
                'risk'        => 'high',
                'new'         => false,
            ],
        ],
        'Information leakage' => [
            'vague_login_error' => [
                'label'       => __( 'Show vague login error messages', 'riffraff' ),
                'description' => __( 'Replaces specific login errors ("wrong password", "unknown username") with a generic message. Prevents attackers from confirming whether a username exists.', 'riffraff' ),
                'risk'        => 'medium',
                'new'         => false,
            ],
            'clean_oembed' => [
                'label'       => __( 'Remove author info from oEmbed', 'riffraff' ),
                'description' => __( 'Strips <code>author_name</code> and <code>author_url</code> from oEmbed responses. These fields can leak display names or profile URLs.', 'riffraff' ),
                'risk'        => 'low',
                'new'         => false,
            ],
            'hide_wp_version' => [
                'label'       => __( 'Hide WordPress version number', 'riffraff' ),
                'description' => __( 'Removes the WordPress version number from the <code>&lt;meta generator&gt;</code> tag, RSS feeds, and script and stylesheet URLs. This makes it harder for attackers to target known vulnerabilities in specific versions. Note: removing the version query string from scripts and stylesheets means browsers can no longer tell when a file has changed — visitors may see outdated CSS or JavaScript until they manually clear their cache. Only enable this if you know what you are doing.', 'riffraff' ),
                'risk'        => 'medium',
                'new'         => true,
            ],
            'hide_rest_index' => [
                'label'       => __( 'Restrict REST API index (<code>/wp-json/</code>)', 'riffraff' ),
                'description' => __( 'Removes routes, namespaces, and authentication details from the REST API root response for non-authenticated visitors. Reduces information available for reconnaissance.', 'riffraff' ),
                'risk'        => 'medium',
                'new'         => true,
            ],
            'block_comment_emails' => [
                'label'       => __( 'Hide comment author emails via REST API', 'riffraff' ),
                'description' => __( 'Strips <code>author_email</code> from REST API comment responses for non-authenticated visitors. Comment emails can otherwise be harvested via <code>/wp/v2/comments</code>.', 'riffraff' ),
                'risk'        => 'medium',
                'new'         => true,
            ],
        ],
        'Attack surface' => [
            'disable_xmlrpc' => [
                'label'       => __( 'Disable XML-RPC', 'riffraff' ),
                'description' => __( 'Completely disables <code>xmlrpc.php</code>. XML-RPC is a common target for brute-force and DDoS amplification attacks. Disable unless you rely on it for Jetpack, the mobile app, or remote publishing.', 'riffraff' ),
                'risk'        => 'high',
                'new'         => true,
            ],
        ],
    ];

    $risk_labels = [
        'high'   => [ 'label' => __( '⚠ High impact', 'riffraff' ) ],
        'medium' => [ 'label' => __( '◆ Medium impact', 'riffraff' ) ],
        'low'    => [ 'label' => __( '● Low impact', 'riffraff' ) ],
    ];

    ?>
    <div class="wrap riffraff-wrap">

        <style>
            .riffraff-wrap {
                max-width: 800px;
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            }
            .riffraff-header {
                display: flex;
                align-items: center;
                gap: 14px;
                margin: 24px 0 28px;
            }
            .riffraff-header h1 {
                font-size: 22px;
                font-weight: 700;
                margin: 0;
                color: #1d2327;
            }
            .riffraff-header .riffraff-version {
                font-size: 12px;
                color: #787c82;
                font-weight: 400;
                background: #f0f0f1;
                padding: 2px 8px;
                border-radius: 3px;
            }
            .riffraff-shield {
                font-size: 32px;
                line-height: 1;
            }
            .riffraff-intro {
                background: #fff;
                border: 1px solid #c3c4c7;
                border-left: 4px solid #2271b1;
                padding: 14px 16px;
                border-radius: 0 4px 4px 0;
                margin-bottom: 28px;
                font-size: 13.5px;
                color: #3c434a;
                line-height: 1.6;
            }
            .riffraff-group {
                margin-bottom: 24px;
            }
            .riffraff-group-title {
                font-size: 11px;
                font-weight: 700;
                text-transform: uppercase;
                letter-spacing: 0.07em;
                color: #787c82;
                margin: 0 0 8px 0;
                padding: 0;
            }
            .riffraff-features {
                background: #fff;
                border: 1px solid #c3c4c7;
                border-radius: 4px;
                overflow: hidden;
            }
            .riffraff-feature {
                display: grid;
                grid-template-columns: 44px 1fr auto;
                align-items: start;
                gap: 0 16px;
                padding: 16px 20px;
                border-bottom: 1px solid #f0f0f1;
                transition: background 0.15s;
            }
            .riffraff-feature:last-child {
                border-bottom: none;
            }
            .riffraff-feature:hover {
                background: #f9f9f9;
            }
            .riffraff-toggle {
                padding-top: 2px;
            }
            .riffraff-toggle input[type="checkbox"] {
                appearance: none;
                -webkit-appearance: none;
                width: 40px;
                height: 22px;
                background: #c3c4c7;
                border-radius: 11px;
                cursor: pointer;
                margin: 0;
                position: relative;
                transition: background 0.2s;
                flex-shrink: 0;
            }
            .riffraff-toggle input[type="checkbox"]::after {
                content: '';
                position: absolute;
                width: 16px;
                height: 16px;
                background: #fff;
                border-radius: 50%;
                top: 3px;
                left: 3px;
                transition: left 0.2s;
                box-shadow: 0 1px 3px rgba(0,0,0,0.2);
            }
            .riffraff-toggle input[type="checkbox"]:checked {
                background: #2271b1;
            }
            .riffraff-toggle input[type="checkbox"]:checked::after {
                left: 21px;
            }
            .riffraff-feature-body {
                display: flex;
                flex-direction: column;
                gap: 5px;
            }
            .riffraff-feature-label {
                font-size: 14px;
                font-weight: 600;
                color: #1d2327;
                line-height: 1.4;
                display: flex;
                align-items: center;
                gap: 8px;
            }
            .riffraff-new-badge {
                font-size: 10px;
                font-weight: 700;
                text-transform: uppercase;
                letter-spacing: 0.05em;
                background: #2271b1;
                color: #fff;
                padding: 1px 6px;
                border-radius: 3px;
            }
            .riffraff-feature-desc {
                font-size: 12.5px;
                color: #646970;
                line-height: 1.55;
            }
            .riffraff-feature-desc code {
                background: #f0f0f1;
                padding: 1px 4px;
                border-radius: 2px;
                font-size: 11.5px;
            }
            .riffraff-badge {
                font-size: 11px;
                font-weight: 500;
                padding: 2px 8px;
                border-radius: 3px;
                white-space: nowrap;
                margin-top: 3px;
                background: #f0f0f1;
                color: #3c434a;
                border: 1px solid #dcdcde;
            }
            .riffraff-submit {
                margin-top: 20px;
                display: flex;
                align-items: center;
                gap: 14px;
            }
            .riffraff-submit .button-primary {
                font-size: 13.5px;
                padding: 6px 18px;
                height: auto;
            }
            .riffraff-footer {
                margin-top: 28px;
                font-size: 12px;
                color: #787c82;
            }
            .riffraff-footer a {
                color: #2271b1;
            }
        </style>
        <script>
        document.addEventListener( 'DOMContentLoaded', function() {
            document.querySelectorAll( 'select[data-controlled-by]' ).forEach( function( select ) {
                var checkbox = document.getElementById( select.dataset.controlledBy );
                if ( ! checkbox ) return;
                function sync() {
                    select.style.opacity       = checkbox.checked ? '1'    : '0.4';
                    select.style.pointerEvents = checkbox.checked ? 'auto' : 'none';
                }
                checkbox.addEventListener( 'change', sync );
            } );
        } );
        </script>

        <div class="riffraff-header">
            <span class="riffraff-shield">🛡️</span>
            <h1><?php esc_html_e( 'Robert Forbids Riffraff', 'riffraff' ); ?></h1>
            <span class="riffraff-version">v202605171328</span>
        </div>

        <div class="riffraff-intro">
            <?php esc_html_e( 'This plugin hardens your WordPress site against common reconnaissance attacks — primarily user enumeration and information leakage. Enable or disable each feature individually. All features are safe to enable for most sites.', 'riffraff' ); ?>
        </div>

        <form method="post" action="options.php">
            <?php settings_fields( 'riffraff_settings_group' ); ?>

            <?php foreach ( $groups as $group_label => $features ) : ?>
            <div class="riffraff-group">
                <h3 class="riffraff-group-title"><?php echo esc_html( $group_label ); ?></h3>
                <div class="riffraff-features">
                    <?php foreach ( $features as $key => $feature ) :
                        $risk    = $feature['risk'];
                        $badge   = $risk_labels[ $risk ];
                        $is_select = ( $feature['type'] ?? 'checkbox' ) === 'select';
                    ?>
                    <div class="riffraff-feature">
                        <?php if ( $is_select ) :
                            $enabled_key = $feature['enabled_key'] ?? ( $key . '_enabled' );
                            $is_enabled  = ! empty( $options[ $enabled_key ] );
                        ?>
                        <div class="riffraff-toggle">
                            <input type="hidden" name="riffraff_options[<?php echo esc_attr( $enabled_key ); ?>]" value="0" />
                            <input
                                type="checkbox"
                                name="riffraff_options[<?php echo esc_attr( $enabled_key ); ?>]"
                                id="riffraff_<?php echo esc_attr( $enabled_key ); ?>"
                                value="1"
                                <?php checked( $is_enabled ); ?>
                            />
                        </div>
                        <div class="riffraff-feature-body">
                            <label class="riffraff-feature-label" for="riffraff_<?php echo esc_attr( $enabled_key ); ?>">
                                <?php echo wp_kses_post( $feature['label'] ); ?>
                            </label>
                            <div class="riffraff-feature-desc">
                                <?php echo wp_kses_post( $feature['description'] ); ?>
                            </div>
                            <div style="margin-top:8px;">
                                <select
                                    name="riffraff_options[<?php echo esc_attr( $key ); ?>]"
                                    id="riffraff_<?php echo esc_attr( $key ); ?>"
                                    style="font-size:12px;opacity:<?php echo $is_enabled ? '1' : '0.4'; ?>;pointer-events:<?php echo $is_enabled ? 'auto' : 'none'; ?>"
                                    data-controlled-by="riffraff_<?php echo esc_attr( $enabled_key ); ?>"
                                >
                                    <?php foreach ( $feature['options'] as $val => $label ) : ?>
                                    <option value="<?php echo esc_attr( $val ); ?>" <?php selected( $options[ $key ] ?? 'both', $val ); ?>>
                                        <?php echo esc_html( $label ); ?>
                                    </option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                        </div>
                        <?php else : ?>
                        <div class="riffraff-toggle">
                            <input type="hidden" name="riffraff_options[<?php echo esc_attr( $key ); ?>]" value="0" />
                            <input
                                type="checkbox"
                                name="riffraff_options[<?php echo esc_attr( $key ); ?>]"
                                id="riffraff_<?php echo esc_attr( $key ); ?>"
                                value="1"
                                <?php checked( ! empty( $options[ $key ] ) ); ?>
                            />
                        </div>
                        <div class="riffraff-feature-body">
                            <label class="riffraff-feature-label" for="riffraff_<?php echo esc_attr( $key ); ?>">
                                <?php echo wp_kses_post( $feature['label'] ); ?>
                            </label>
                            <div class="riffraff-feature-desc">
                                <?php echo wp_kses_post( $feature['description'] ); ?>
                            </div>
                        </div>
                        <?php endif; ?>
                        <div>
                            <span class="riffraff-badge">
                                <?php echo esc_html( $badge['label'] ); ?>
                            </span>
                        </div>
                    </div>
                    <?php endforeach; ?>
                </div>
            </div>
            <?php endforeach; ?>

            <div class="riffraff-submit">
                <?php submit_button( __( 'Save settings', 'riffraff' ), 'primary', 'submit', false ); ?>
                <?php settings_errors( 'riffraff_options' ); ?>
            </div>
        </form>

        <div class="riffraff-footer">
            <?php
            printf(
                wp_kses(
                    /* translators: %s: Codeberg link */
                    __( 'Robert Forbids Riffraff &mdash; <a href="%s" target="_blank" rel="noopener">View on Codeberg</a> &mdash; GPLv2', 'riffraff' ),
                    [ 'a' => [ 'href' => [], 'target' => [], 'rel' => [] ] ]
                ),
                'https://codeberg.org/robertj/riffraff'
            );
            ?>
        </div>

    </div>
    <?php
}
