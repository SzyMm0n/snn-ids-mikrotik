# SNN-IDS — common tasks. `make demo` runs the whole pipeline on PLACEHOLDER data.
PY      ?= .venv/bin/python
MODEL   ?= models/$(shell $(PY) -c "import yaml;print(yaml.safe_load(open('config.yaml'))['model']['name'])")
REPLAY  ?= $(firstword $(wildcard data/placeholder/test/*.csv))

.PHONY: daily final demo placeholder train export evaluate test real clean venv

venv:
	uv venv --python 3.12 .venv
	uv pip install --python $(PY) -e ".[dev,plots]"

demo: placeholder train export evaluate test
	@echo "demo done: see reports/ and routeros/ (PLACEHOLDER data)"

placeholder:
	$(PY) -m snn_ids.placeholder_data

train:
	$(PY) -m snn_ids.train --placeholder

export:
	$(PY) -m snn_ids.export_routeros $(MODEL).int.json --replay $(REPLAY) --steps 300

evaluate:
	$(PY) -m snn_ids.evaluate $(MODEL).int.json --placeholder

test:
	$(PY) -m pytest -q

# same pipeline on real lab data (data/raw, data/attacks, data/test)
real:
	$(PY) -m snn_ids.train
	$(PY) -m snn_ids.export_routeros $(MODEL).int.json --replay $(firstword $(wildcard data/test/*.csv))
	$(PY) -m snn_ids.evaluate $(MODEL).int.json

# home collection: nightly comparison SNN / random forest / threshold (tools/daily.sh = cron)
daily:
	$(PY) -m snn_ids.daily

# once, at the very end: the same comparison on the test days + verdict
final:
	$(PY) -m snn_ids.daily --final

clean:
	rm -rf data/placeholder models/*.json models/*.pt reports/*.md reports/*.png
