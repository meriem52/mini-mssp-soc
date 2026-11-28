.PHONY: install test demo

install:
	pip install -r requirements.txt

test:
	python -m unittest discover -s tests -v

# End-to-end demo on the bundled sample alerts (no Wazuh needed)
demo:
	python -m mssp.process --alerts samples/alerts_sample.ndjson --db data/demo.db --offline
	python -m mssp.cases --db data/demo.db list
	python -m mssp.kpi --db data/demo.db
	python -m mssp.dashboard --db data/demo.db --out dashboards/dashboard.html
