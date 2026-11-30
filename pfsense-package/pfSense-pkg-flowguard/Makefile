# FlowGuard pfSense package (all-in-one: collector, SQLite storage, WebGUI; ADR-021..023).
# Modelled on Netgate's sysutils/pfSense-pkg-Cron and net-mgmt/pfSense-pkg-softflowd.
# NOT built with the ports framework yet: staging builds use
# scripts/staging/pfsense_build_pkg.sh. This Makefile is the reference for a
# future ports submission and is UNVERIFIED.
#
# LICENSE: intentionally not set. The project owner has not chosen a license
# License: Apache-2.0 (see LICENSE).

PORTNAME=	pfSense-pkg-flowguard
PORTVERSION=	0.5.0
CATEGORIES=	net-mgmt
MASTER_SITES=	# empty
DISTFILES=	# empty
EXTRACT_ONLY=	# empty

MAINTAINER=	flowguard@localhost.invalid
COMMENT=	pfSense package FlowGuard (all-in-one network flow analytics)

NO_BUILD=	yes
NO_MTREE=	yes

SUB_FILES=	pkg-install pkg-deinstall
SUB_LIST=	PORTNAME=${PORTNAME}

do-extract:
	${MKDIR} ${WRKSRC}

do-install:
	${MKDIR} ${STAGEDIR}/etc/inc/priv ${STAGEDIR}${DATADIR}
	${MKDIR} ${STAGEDIR}${PREFIX}/libexec
	${MKDIR} ${STAGEDIR}${PREFIX}/pkg
	${MKDIR} ${STAGEDIR}${PREFIX}/pkg/flowguard
	${MKDIR} ${STAGEDIR}${PREFIX}/www/packages/flowguard
	${MKDIR} ${STAGEDIR}${PREFIX}/www/widgets/include
	${MKDIR} ${STAGEDIR}${PREFIX}/www/widgets/widgets
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/libexec/flowguard_job.php ${STAGEDIR}${PREFIX}/libexec
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/libexec/flowguardd.php ${STAGEDIR}${PREFIX}/libexec
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard.inc ${STAGEDIR}${PREFIX}/pkg
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard.xml ${STAGEDIR}${PREFIX}/pkg
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/blocklist.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/daemon.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/detection.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/engine.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/geoip.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/intelligence.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/jobs.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/netaddr.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/netguard.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/netflow_decoder.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/page.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/reputation.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/resolver.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/settings.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/storage.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/telegram.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/pkg/flowguard/ui.inc ${STAGEDIR}${PREFIX}/pkg/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/www/packages/flowguard/alerts.php ${STAGEDIR}${PREFIX}/www/packages/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/www/packages/flowguard/audit.php ${STAGEDIR}${PREFIX}/www/packages/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/www/packages/flowguard/blocked.php ${STAGEDIR}${PREFIX}/www/packages/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/www/packages/flowguard/dashboard.php ${STAGEDIR}${PREFIX}/www/packages/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/www/packages/flowguard/destinations.php ${STAGEDIR}${PREFIX}/www/packages/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/www/packages/flowguard/flows.php ${STAGEDIR}${PREFIX}/www/packages/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/www/packages/flowguard/hosts.php ${STAGEDIR}${PREFIX}/www/packages/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/www/packages/flowguard/index.php ${STAGEDIR}${PREFIX}/www/packages/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/www/packages/flowguard/intel.php ${STAGEDIR}${PREFIX}/www/packages/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/www/packages/flowguard/status.php ${STAGEDIR}${PREFIX}/www/packages/flowguard
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/www/widgets/include/flowguard.inc ${STAGEDIR}${PREFIX}/www/widgets/include
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/www/widgets/widgets/flowguard.widget.php ${STAGEDIR}${PREFIX}/www/widgets/widgets
	${INSTALL_DATA} ${FILESDIR}/etc/inc/priv/flowguard.priv.inc ${STAGEDIR}/etc/inc/priv
	${INSTALL_DATA} ${FILESDIR}${DATADIR}/info.xml ${STAGEDIR}${DATADIR}
	@${REINPLACE_CMD} -i '' -e "s|%%PKGVERSION%%|${PKGVERSION}|" \
		${STAGEDIR}${PREFIX}/pkg/flowguard.xml \
		${STAGEDIR}${DATADIR}/info.xml

.include <bsd.port.mk>
