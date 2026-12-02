"""
SecureBox dashboard. Reads the files the other modules write:
  logs/scores.json   (correlator)
  logs/state.json    (responder)
  logs/alerts.log    (responder)
  logs/events.jsonl  (watchers; used for the compliance panel)

Run from the repo root:  python -m dashboard.app
Open:                    http://127.0.0.1:5000
"""
import json
import os

from flask import Flask, Response, jsonify

from engine.schema import parse_line

SCORES_PATH = "logs/scores.json"
STATE_PATH = "logs/state.json"
ALERTS_PATH = "logs/alerts.log"
EVENTS_PATH = "logs/events.jsonl"

app = Flask(__name__)


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (IOError, ValueError):
        return default


def tail_lines(path, n):
    try:
        with open(path, encoding="utf-8") as f:
            lines = [l.rstrip("\n") for l in f if l.strip()]
    except IOError:
        return []
    return lines[-n:]


def compliance_events(n=10):
    found = []
    for line in tail_lines(EVENTS_PATH, 2000):
        event, errors = parse_line(line)
        if not errors and event["source"] == "compliance_monitor":
            found.append(event)
    return found[-n:]


@app.route("/api/status")
def status():
    scores = load_json(SCORES_PATH, {}).get("entities", {})
    state = load_json(STATE_PATH, {})
    entities = [dict(v, entity=k) for k, v in scores.items()]
    entities.sort(key=lambda e: -e["score"])
    comp = compliance_events()
    return jsonify({
        "entities": entities,
        "blocked_ips": state.get("blocked_ips", {}),
        "contained_containers": state.get("contained_containers", {}),
        "alerts": list(reversed(tail_lines(ALERTS_PATH, 30))),
        "compliance": {"ok": len(comp) == 0, "events": comp},
    })


PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><title>SecureBox</title>
<style>
 body{font-family:Arial,sans-serif;background:#10151c;color:#e6edf3;margin:0;padding:20px}
 h1{margin:0 0 4px} .sub{color:#8b949e;margin-bottom:16px}
 .grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
 .card{background:#1a222c;border-radius:8px;padding:14px}
 .full{grid-column:1/3} h2{margin:0 0 10px;font-size:16px}
 table{width:100%;border-collapse:collapse;font-size:14px}
 td,th{padding:6px;text-align:left;border-bottom:1px solid #2b3643}
 .bar{background:#2b3643;border-radius:4px;height:10px;width:120px;display:inline-block}
 .fill{height:10px;border-radius:4px}
 .critical{color:#ff6b6b}.high{color:#ffa94d}.medium{color:#ffd43b}.low{color:#69db7c}
 .ok{color:#69db7c}.bad{color:#ff6b6b} pre{margin:0;font-size:12px;white-space:pre-wrap}
</style></head><body>
<h1>SecureBox</h1><div class="sub">Live risk dashboard (refreshes every 3 s) <span id="t"></span></div>
<div class="grid">
 <div class="card full"><h2>Risk scores</h2><table id="scores"></table></div>
 <div class="card"><h2>Blocked IPs</h2><table id="ips"></table></div>
 <div class="card"><h2>Contained containers</h2><table id="ctr"></table></div>
 <div class="card"><h2>Compliance (DPDP)</h2><div id="comp"></div></div>
 <div class="card"><h2>Active alerts</h2><pre id="alerts"></pre></div>
</div>
<script>
function esc(s){var d=document.createElement('div');d.textContent=String(s);return d.innerHTML;}
function color(l){return l=='critical'?'#ff6b6b':l=='high'?'#ffa94d':l=='medium'?'#ffd43b':'#69db7c';}
function rows(obj){
  var k=Object.keys(obj); if(!k.length) return '<tr><td>None</td></tr>';
  return k.map(function(n){var v=obj[n];
    return '<tr><td>'+esc(n)+'</td><td>'+esc(v.mode)+'</td><td>'+esc(v.time)+'</td></tr>';}).join('');}
function refresh(){
 fetch('/api/status').then(function(r){return r.json();}).then(function(d){
  var h='<tr><th>Entity</th><th>Score</th><th></th><th>Level</th><th>Why</th></tr>';
  if(!d.entities.length) h+='<tr><td colspan="5">No activity in the time window</td></tr>';
  d.entities.forEach(function(e){
   h+='<tr><td>'+esc(e.entity)+'</td><td>'+esc(e.score)+'</td><td><div class="bar"><div class="fill" style="width:'
    +Number(e.score)+'%;background:'+color(e.level)+'"></div></div></td><td class="'+esc(e.level)+'">'
    +esc(e.level)+'</td><td>'+esc(e.reasons.join('; '))+'</td></tr>';});
  document.getElementById('scores').innerHTML=h;
  document.getElementById('ips').innerHTML=rows(d.blocked_ips);
  document.getElementById('ctr').innerHTML=rows(d.contained_containers);
  var c=d.compliance;
  document.getElementById('comp').innerHTML=c.ok?'<span class="ok">No compliance issues reported</span>'
   :'<span class="bad">'+c.events.length+' issue(s)</span><br>'+c.events.map(function(e){
     return esc(e.event_type)+': '+esc(e.details);}).join('<br>');
  document.getElementById('alerts').textContent=d.alerts.length?d.alerts.join('\\n'):'No alerts yet';
  document.getElementById('t').textContent=' | updated '+new Date().toLocaleTimeString();
 });
}
refresh(); setInterval(refresh,3000);
</script></body></html>"""


@app.route("/")
def index():
    return Response(PAGE, mimetype="text/html")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
