<?php
/* stub of pfSense's filter.inc: filter_configure() only counts the call (the real one queues "filter reload") */
function filter_configure() {
	$GLOBALS['FAKE']['reloads']++;
	return 0;
}
