<?php
/*
 * flowguard.widget.php - FlowGuard dashboard widget (read-only).
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 * Structure follows pfSense's own gateways.widget.php.
 */
require_once('guiconfig.inc');
require_once('/usr/local/pkg/flowguard/page.inc');

/* Validate the widgetkey exactly like core widgets do. */
$widgetkey = 'flowguard-0';
if (!empty($_POST['widgetkey']) || !empty($_GET['widgetkey'])) {
	$rwidgetkey = isset($_POST['widgetkey']) ? $_POST['widgetkey'] : (isset($_GET['widgetkey']) ? $_GET['widgetkey'] : null);
	if (is_valid_widgetkey($rwidgetkey, $user_settings, __FILE__)) {
		$widgetkey = $rwidgetkey;
	} else {
		print gettext("Invalid Widget Key");
		exit;
	}
}

if (!function_exists('flowguard_widget_body')) {
	function flowguard_widget_body() {
		$nowMs = fg_now_ms();
		$since = intdiv($nowMs, 1000) - 3600;
		$store = fg_open_reader();
		$health = $store === null ? array() : $store->healthRows();
		list($state, $detail) = fg_collector_status($health, $nowMs, flowguard_daemon_running());
		$o = '<tr><td>' . gettext('Collector') . '</td><td><span class="label label-' . fg_state_class($state) . '">' .
		    fg_h($state) . '</span> ' . fg_h($detail) . '</td></tr>';
		if ($store !== null) {
			$s = $store->summary($since);
			$o .= '<tr><td>' . gettext('Last hour') . '</td><td>' . fg_h(fg_bytes($s['sent'])) . ' ' . gettext('sent') . ', ' .
			    fg_h(fg_bytes($s['recv'])) . ' ' . gettext('received') . ', ' . fg_h(fg_num($s['hosts'])) . ' ' . gettext('hosts') . '</td></tr>';
			$o .= '<tr><td>' . gettext('Last flow') . '</td><td>' . fg_h(fg_age($s['last_flow_ms'], $nowMs)) . '</td></tr>';
			foreach ($store->topHosts($since, 3) as $h) {
				$o .= '<tr><td>' . fg_link_host($h['ip']) . '</td><td>' . fg_h(fg_bytes($h['sent'])) . ' / ' . fg_h(fg_bytes($h['recv'])) . '</td></tr>';
			}
			$open = $store->one("SELECT COUNT(*) AS n FROM security_alerts WHERE status = 'open'");
			if ($open && (int)$open['n'] > 0) {
				$o .= '<tr><td>' . gettext('Open alerts') . '</td><td><a href="/packages/flowguard/alerts.php">' . fg_h((int)$open['n']) . '</a></td></tr>';
			}
			$store->close();
		} else {
			$o .= '<tr><td colspan="2">' . gettext('No data yet.') . '</td></tr>';
		}
		return $o;
	}
}

if (!empty($_REQUEST['ajax'])) {
	print(flowguard_widget_body());
	exit;
}
?>
<div class="table-responsive">
	<table class="table table-striped table-hover table-condensed">
		<tbody id="<?=htmlspecialchars($widgetkey)?>-fgbody">
<?php print(flowguard_widget_body()); ?>
		</tbody>
	</table>
</div>
<script>
//<![CDATA[
events.push(function(){
	function flowguard_callback(s) {
		$(<?= json_encode('#' . $widgetkey . '-fgbody') ?>).html(s);
	}
	var postdata = { ajax: "ajax", widgetkey: <?=json_encode($widgetkey)?> };
	var flowguardObject = new Object();
	flowguardObject.name = "FlowGuard";
	flowguardObject.url = "/widgets/widgets/flowguard.widget.php";
	flowguardObject.callback = flowguard_callback;
	flowguardObject.parms = postdata;
	flowguardObject.freq = 6;
	register_ajax(flowguardObject);
});
//]]>
</script>
