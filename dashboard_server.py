from flask import Flask, jsonify
from database import get_all_packets, get_all_alerts, get_summary
import os, webbrowser

app = Flask(__name__)

# This finds dashboard.html in the same folder as this script
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

@app.route('/')
def index():
    path = os.path.join(BASE_DIR, 'dashboard.html')
    with open(path, 'r', encoding='utf-8') as f:
        return f.read(    )

@app.route('/api/summary')
def summary():
    return jsonify(get_summary())

@app.route('/api/alerts')
def alerts():
    data = get_all_alerts()
    return jsonify([{"id":r[0],"time":r[1],"type":r[2],"src_ip":r[3],"details":r[4]} for r in data])

@app.route('/api/packets')
def packets():
    data = get_all_packets()[-100:]
    return jsonify([{"id":r[0],"time":r[1],"src_ip":r[2],"dst_ip":r[3],"protocol":r[4],"size":r[5]} for r in data])

if __name__ == '__main__':
   # webbrowser.open('http://127.0.0.1:5000')
   app.run(debug=False, port=5000)
