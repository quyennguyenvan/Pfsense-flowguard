<?php
/*
 * flowguard.priv.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Package-provided privileges, placed in /etc/inc/priv/ exactly as Netgate's
 * Cron and softflowd packages do. The built-in admin account has all pages.
 *
 *  - page-services-flowguard: look at the FlowGuard pages. Cannot change the firewall.
 *  - page-services-flowguard-firewall: the Blocked page, and the Block / Unblock
 *    buttons on the other pages (ADR-024). They check this privilege on the
 *    server (isAllowedPage) before touching the firewall, so a user who only has
 *    the first privilege never sees them work, even with a hand-made request.
 *
 *  - page-services-flowguard-admin: the Intelligence page (GeoIP database download,
 *    AbuseIPDB key, database snapshot download, ADR-025) and the "Check reputation"
 *    button. Reputation checks use the stored key and send addresses to AbuseIPDB;
 *    the snapshot contains every flow, so both are administrator-only.
 *
 * The first privilege lists the pages explicitly (not "packages/flowguard/*") so
 * that the Blocked and Intelligence pages are NOT covered by it.
 */

global $priv_list;

$priv_list['page-services-flowguard'] = array();
$priv_list['page-services-flowguard']['name'] = "WebCfg - Services: FlowGuard package";
$priv_list['page-services-flowguard']['descr'] = "Allow access to the FlowGuard package GUI (flow analytics; cannot change firewall rules)";
$priv_list['page-services-flowguard']['match'] = array();
$priv_list['page-services-flowguard']['match'][] = "pkg.php?xml=flowguard.xml*";
$priv_list['page-services-flowguard']['match'][] = "pkg_edit.php?xml=flowguard.xml*";
foreach (array('index', 'dashboard', 'flows', 'hosts', 'destinations', 'alerts', 'audit', 'status') as $flowguard_page) {
	$priv_list['page-services-flowguard']['match'][] = "packages/flowguard/{$flowguard_page}.php*";
}
unset($flowguard_page);
$priv_list['page-services-flowguard']['match'][] = "widgets/widgets/flowguard.widget.php*";

$priv_list['page-services-flowguard-firewall'] = array();
$priv_list['page-services-flowguard-firewall']['name'] = "WebCfg - Services: FlowGuard block list (changes firewall rules)";
$priv_list['page-services-flowguard-firewall']['descr'] = "Allow blocking and unblocking IP addresses from FlowGuard. This edits the alias FLOWGUARD_BLOCKLIST and two floating rules. Also needs the FlowGuard package GUI privilege to see the other pages.";
$priv_list['page-services-flowguard-firewall']['match'] = array();
$priv_list['page-services-flowguard-firewall']['match'][] = "packages/flowguard/blocked.php*";

$priv_list['page-services-flowguard-admin'] = array();
$priv_list['page-services-flowguard-admin']['name'] = "WebCfg - Services: FlowGuard intelligence settings (API key, database download)";
$priv_list['page-services-flowguard-admin']['descr'] = "Allow the FlowGuard Intelligence page: download the GeoIP database, store the AbuseIPDB API key and download a copy of the FlowGuard database (it contains every recorded conversation). Also needs the FlowGuard package GUI privilege to see the other pages.";
$priv_list['page-services-flowguard-admin']['match'] = array();
$priv_list['page-services-flowguard-admin']['match'][] = "packages/flowguard/intel.php*";

?>
