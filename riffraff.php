<?php
/**
 * Robert Forbids Riffraff
 *
 * @package       RIFFRAFF
 * @author        Robert Joosten
 * @license       GPLv2
 * @version       202605171328 
 *
 * @wordpress-plugin
 * Plugin Name:   Robert Forbids Riffraff
 * Plugin URI:    https://codeberg.org/robertj/riffraff
 * Description:   Lightweight WordPress hardening plugin. Blocks user enumeration, hides version info, disables directory listing warnings, disables XML-RPC, and more — all configurable via the admin panel.
 * Version:       202605140652 
 * Author:        Robert Joosten
 * Text Domain:   riffraff
 * Domain Path:   /languages
 * License:       GPLv2
 * License URI:   https://www.gnu.org/licenses/gpl-2.0.html
 *
 * You should have received a copy of the GNU General Public License
 * along with Robert Forbids Riffraff. If not, see <https://www.gnu.org/licenses/gpl-2.0.html/>.
 */

// Exit if accessed directly.
if ( ! defined( 'ABSPATH' ) ) exit;

// ============================================================
// HELPERS
// ============================================================

function riffraff_get_options(): array {
    $defaults = [
        // Original features
        'rest_users_enabled'    => 1,
        'rest_users_mode'       => 'both',
        'block_sitemap_users'   => 1,
        'vague_login_error'     => 1,
        'block_author_query'    => 1,
        'clean_oembed'          => 1,
        // New features
        'disable_xmlrpc'        => 1,
        'hide_wp_version'       => 0,
        'hide_rest_index'       => 1,
        'block_comment_emails'  => 1,
    ];

    $saved = get_option( 'riffraff_options', [] );
    return wp_parse_args( $saved, $defaults );
}

function riffraff_option( string $key ): bool {
    $options = riffraff_get_options();
    return ! empty( $options[ $key ] );
}

// ============================================================
// FEATURE: Block REST API /users endpoint for unauthenticated visitors
// Mode: auth = authentication layer only, endpoint = unregister routes, both = both
// ============================================================

$rest_users_enabled = riffraff_option( 'rest_users_enabled' );
$rest_users_mode    = riffraff_get_options()['rest_users_mode'] ?? 'both';

if ( $rest_users_enabled && in_array( $rest_users_mode, [ 'auth', 'both' ], true ) ) {
    add_filter( 'rest_authentication_errors', function( $access ) {
        if ( is_user_logged_in() ) {
            return $access;
        }

        $uri        = $_SERVER['REQUEST_URI'] ?? '';
        $rest_route = $_REQUEST['rest_route'] ?? '';

        if (
            preg_match( '/\/users(\/|$|\?)/i', $uri ) !== 0 ||
            preg_match( '/\/users(\/|$|\?)/i', $rest_route ) !== 0
        ) {
            return new \WP_Error(
                'rest_cannot_access',
                esc_html__( 'Only authenticated users can access the User endpoint REST API.', 'riffraff' ),
                [ 'status' => rest_authorization_required_code() ]
            );
        }

        return $access;
    } );
}

// ============================================================
// ORIGINAL FEATURE: Remove users from XML sitemap
// ============================================================

if ( riffraff_option( 'block_sitemap_users' ) ) {
    add_filter( 'wp_sitemaps_add_provider', function( $provider, $name ) {
        if ( 'users' === $name ) {
            return false;
        }
        return $provider;
    }, 10, 2 );
}

// ============================================================
// ORIGINAL FEATURE: Vague login error messages
// ============================================================

if ( riffraff_option( 'vague_login_error' ) ) {
    add_filter( 'login_errors', function() {
        return esc_html__( 'Something went wrong. Please try again later.', 'riffraff' );
    } );
}

// ============================================================
// ORIGINAL FEATURE: Block ?author=<number> enumeration
// ============================================================

if ( riffraff_option( 'block_author_query' ) ) {
    add_action( 'init', function() {
        if (
            isset( $_REQUEST['author'] ) &&
            preg_match( '/\d/', $_REQUEST['author'] ) > 0 &&
            ! is_user_logged_in()
        ) {
            wp_die(
                esc_html__( 'Forbidden: numeric author queries are not allowed.', 'riffraff' ),
                esc_html__( 'Forbidden', 'riffraff' ),
                [ 'response' => 403 ]
            );
        }
    } );
}

// ============================================================
// ORIGINAL FEATURE: Remove author info from oEmbed responses
// Fixed: original used non-existent filter 'remove_author_from_oembed'
// ============================================================

if ( riffraff_option( 'clean_oembed' ) ) {
    add_filter( 'oembed_response_data', function( $data ) {
        unset( $data['author_url'], $data['author_name'] );
        return $data;
    } );
}

// ============================================================
// NEW FEATURE: Disable XML-RPC entirely
// ============================================================

if ( riffraff_option( 'disable_xmlrpc' ) ) {
    add_filter( 'xmlrpc_enabled', '__return_false' );
}

// (endpoint mode handled above in rest_users_mode block)

if ( $rest_users_enabled && in_array( $rest_users_mode, [ 'endpoint', 'both' ], true ) ) {
    add_filter( 'rest_endpoints', function( $endpoints ) {
        if ( ! is_user_logged_in() ) {
            unset( $endpoints['/wp/v2/users'] );
            unset( $endpoints['/wp/v2/users/(?P<id>[\d]+)'] );
        }
        return $endpoints;
    } );
}

// ============================================================
// NEW FEATURE: Hide WordPress version number
// Removes version from <meta generator>, RSS feeds, and scripts/styles
// ============================================================

if ( riffraff_option( 'hide_wp_version' ) ) {
    remove_action( 'wp_head', 'wp_generator' );

    add_filter( 'the_generator', '__return_empty_string' );

    add_filter( 'style_loader_src', function( $src ) {
        return remove_query_arg( 'ver', $src );
    } );

    add_filter( 'script_loader_src', function( $src ) {
        return remove_query_arg( 'ver', $src );
    } );
}

// ============================================================
// NEW FEATURE: Restrict /wp-json/ index for non-authenticated users
// Strips routes, namespaces and authentication info from the root response
// ============================================================

if ( riffraff_option( 'hide_rest_index' ) ) {
    add_filter( 'rest_index', function( $response ) {
        if ( is_user_logged_in() ) {
            return $response;
        }

        $data = $response->get_data();
        unset( $data['routes'] );
        unset( $data['namespaces'] );
        unset( $data['authentication'] );
        $response->set_data( $data );

        return $response;
    } );
}

// ============================================================
// NEW FEATURE: Hide comment author email addresses via REST API
// ============================================================

if ( riffraff_option( 'block_comment_emails' ) ) {
    add_filter( 'rest_prepare_comment', function( $response ) {
        if ( is_user_logged_in() ) {
            return $response;
        }

        $data = $response->get_data();
        unset( $data['author_email'] );
        $response->set_data( $data );

        return $response;
    } );
}

// ============================================================
// ADMIN PANEL
// ============================================================

if ( is_admin() ) {
    require_once plugin_dir_path( __FILE__ ) . 'admin/admin-page.php';
}

// eof
