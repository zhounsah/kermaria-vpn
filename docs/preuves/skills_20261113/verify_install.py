import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
SKILLS = Path.home() / '.codex' / 'skills'
NAMES = ['graphify', 'context-optimization', 'context-compression',
         'filesystem-context', 'systematic-debugging', 'verification-before-completion']
os.environ['PYTHONUTF8'] = '1'
validator = SKILLS / '.system/skill-creator/scripts/quick_validate.py'
results = {}
for name in NAMES:
    validation = subprocess.run([shutil.which('python'), str(validator), str(SKILLS / name)],
                                capture_output=True, text=True, encoding='utf-8')
    valid = validation.returncode == 0
    assert valid, (name, validation.stdout, validation.stderr)
    p = SKILLS / name / 'SKILL.md'
    results[name] = {'valid': valid, 'sha256': hashlib.sha256(p.read_bytes()).hexdigest(),
                     'files': len(list((SKILLS / name).rglob('*')))}

from graphify.extract import extract
from graphify.build import build_from_json
import networkx as nx

fixture = ROOT / 'fixture'
fixture.mkdir()
(fixture / 'service.py').write_text('def greet(name):\n    return "Bonjour " + name\n', encoding='utf-8')
(fixture / 'client.py').write_text('from service import greet\n\ndef run():\n    return greet("LAB_ONLY")\n', encoding='utf-8')
extraction = extract(sorted(fixture.glob('*.py')), cache_root=fixture, root=fixture, parallel=False)
assert len(extraction['nodes']) >= 3, extraction
assert extraction['edges'], extraction
graph = build_from_json(extraction, directed=True, root=fixture)
graph_path = fixture / 'graphify-out' / 'graph.json'
graph_path.parent.mkdir(exist_ok=True)
graph_path.write_text(json.dumps(nx.node_link_data(graph), ensure_ascii=False), encoding='utf-8')
cli = Path.home() / '.local/bin/graphify.exe'
commands = [
    ['query', 'greet', '--budget', '600', '--graph', str(graph_path)],
    ['explain', 'greet', '--graph', str(graph_path)],
]
outputs = []
for args in commands:
    result = subprocess.run([str(cli), *args], cwd=fixture, capture_output=True, text=True, encoding='utf-8')
    outputs.append({'args': args, 'exit_code': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr})
    assert result.returncode == 0, outputs[-1]
    assert 'greet' in result.stdout, outputs[-1]
summary = {'skills': results, 'graphify_version': subprocess.check_output([str(cli), '--version'], text=True).strip(),
           'smoke': {'files': 2, 'nodes': len(extraction['nodes']), 'edges': len(extraction['edges']), 'commands': outputs}}
(ROOT / 'verification.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
print(json.dumps(summary, ensure_ascii=False, indent=2))
