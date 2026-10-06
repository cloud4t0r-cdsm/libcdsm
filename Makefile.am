AUTOMAKE_OPTIONS = foreign
SUBDIRS = src tests
ACLOCAL_AMFLAGS = -I m4

pkgconfigdir = $(libdir)/pkgconfig
pkgconfig_DATA = libcdsm.pc

# Force l'installation récursive des données (headers dans src/)
install-data-local: install-data-recursive

# Cible de commodité à la racine pour nettoyer le dossier de build out-of-tree
# (à lancer depuis le répertoire source, pas depuis build/)
clean-build:
	@echo "Nettoyage du dossier de build (out-of-tree)..."
	@if [ -d "build" ]; then rm -rf build; echo "Dossier build supprimé."; else echo "Aucun dossier build à nettoyer."; fi

.PHONY: clean-build 


