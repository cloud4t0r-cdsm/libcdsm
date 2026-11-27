# Tests d'intégration netns (exécutés manuellement, pas par 'make check')
# Ce script nécessite Linux user namespaces (unshare) et ne peut pas tourner
# dans un conteneur CI standard sans privilèges.

EXTRA_DIST = cdsm_lab.c conn_probe.c silent_hold.c run_tests.sh run_asan_loop.sh README.md

# Copier run_tests.sh, cdsm_lab.c, conn_probe.c et silent_hold.c dans le
# répertoire de build pour l'exécution
all-local:
	cp $(srcdir)/run_tests.sh .
	cp $(srcdir)/run_asan_loop.sh .
	cp $(srcdir)/cdsm_lab.c .
	cp $(srcdir)/conn_probe.c .
	cp $(srcdir)/silent_hold.c .
