# Common tasks. Run `make` to see this list.
.PHONY: help run demo doctor test deb wheel dist install uninstall screenshots clean

PY := PYTHONPATH=src python3

help:
	@echo "make run          start the app from this folder (no install)"
	@echo "make demo         start with made-up sample traffic"
	@echo "make doctor       check this computer's setup"
	@echo "make test         run all tests (Python and JavaScript)"
	@echo "make deb          build dist/network-inspector_<version>_all.deb"
	@echo "make wheel        build the Python wheel and source archive"
	@echo "make dist         both of the above"
	@echo "make install      install on this computer (./install.sh)"
	@echo "make uninstall    remove it"
	@echo "make screenshots  regenerate docs/screenshots from demo mode"
	@echo "make clean        delete build output"

run:
	$(PY) -m network_inspector

demo:
	$(PY) -m network_inspector --demo

doctor:
	$(PY) -m network_inspector --doctor

test:
	python3 -m unittest discover -s tests -v
	node --test tests/js/*.mjs

deb:
	./packaging/build-deb.sh

wheel:
	python3 -m build 2>/dev/null || uv build

dist: deb wheel

install:
	./install.sh

uninstall:
	./install.sh --uninstall

screenshots:
	python3 tools/screenshots.py

clean:
	rm -rf build dist src/*.egg-info
	find . -name __pycache__ -prune -exec rm -rf {} +
