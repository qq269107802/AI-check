# -*- coding: utf-8 -*-
"""把 signin-all/worker.js 更新到 Cloudflare Workers（signin-all）的部署脚本。

用法：
  CLOUDFLARE_API_TOKEN=xxx python deploy.py [account_id]

API Token 需要 Account 级别的 Workers Scripts:Edit 权限。
脚本会先下载线上 worker.js 做备份，再上传新版；绑定(KV/Secret)原样继承，不会被清掉。
"""
import json
import os
import sys
import time
import urllib.request
import urllib.error
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT_NAME = 'signin-all'
API = 'https://api.cloudflare.com/client/v4'

token = os.environ.get('CLOUDFLARE_API_TOKEN', '')
account_id = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('CLOUDFLARE_ACCOUNT_ID', '')
if not token:
    print('缺少 CLOUDFLARE_API_TOKEN')
    sys.exit(1)
if not account_id:
    print('缺少 account id（把 32 位 Account ID 作为参数传入，或设 CLOUDFLARE_ACCOUNT_ID）')
    sys.exit(1)


def api(method, path, body=None, headers=None):
    req = urllib.request.Request(API + path, method=method)
    req.add_header('Authorization', 'Bearer ' + token)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    data = None
    if body is not None:
        data = json.dumps(body).encode('utf-8')
        req.add_header('Content-Type', 'application/json')
    try:
        with urllib.request.urlopen(req, data=data, timeout=60) as res:
            return res.status, json.loads(res.read().decode('utf-8'))
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode('utf-8'))
        except Exception:
            return e.code, {}


def multipart_upload(script_text, compat_date):
    boundary = '----wbx' + str(int(time.time() * 1000))
    metadata = {
        'main_module': 'worker.js',
        'compatibility_date': compat_date,
        'bindings': [{'type': 'inherit', 'name': '*'}],
    }
    parts = []
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="metadata"; filename="metadata.json"\r\n'
                 'Content-Type: application/json\r\n\r\n' + json.dumps(metadata) + '\r\n')
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="worker.js"; filename="worker.js"\r\n'
                 'Content-Type: application/javascript+module\r\n\r\n' + script_text + '\r\n')
    parts.append(f'--{boundary}--\r\n')
    body = ''.join(parts).encode('utf-8')
    req = urllib.request.Request(
        f'{API}/accounts/{account_id}/workers/scripts/{SCRIPT_NAME}', method='PUT', data=body)
    req.add_header('Authorization', 'Bearer ' + token)
    req.add_header('Content-Type', f'multipart/form-data; boundary={boundary}')
    with urllib.request.urlopen(req, timeout=120) as res:
        return res.status, json.loads(res.read().decode('utf-8'))


# 1. 确认 Worker 存在
code, data = api('GET', f'/accounts/{account_id}/workers/scripts')
if code != 200 or not data.get('success'):
    print('读取 Worker 列表失败：', code, json.dumps(data, ensure_ascii=False)[:400])
    sys.exit(1)
names = [s.get('id') for s in data.get('result', [])]
print('现有 Worker：', ', '.join(names))
if SCRIPT_NAME not in names:
    print(f'找不到名为 {SCRIPT_NAME} 的 Worker')
    sys.exit(1)

# 2. 备份线上当前代码
code, raw = api('GET', f'/accounts/{account_id}/workers/scripts/{SCRIPT_NAME}',
                headers={'Accept': 'application/javascript'})
backup = HERE / f'backup-{SCRIPT_NAME}-{int(time.time())}.js'
if isinstance(raw, str):
    backup.write_text(raw, encoding='utf-8')
else:
    # api() 尝试 JSON 解析失败时会返回 dict；重新用原始方式拉一次
    req = urllib.request.Request(f'{API}/accounts/{account_id}/workers/scripts/{SCRIPT_NAME}')
    req.add_header('Authorization', 'Bearer ' + token)
    with urllib.request.urlopen(req, timeout=60) as res:
        backup.write_bytes(res.read())
print('已备份线上代码到', backup.name)

# 3. 取最近版本的 compatibility_date
compat_date = '2024-09-23'
code, data = api('GET', f'/accounts/{account_id}/workers/scripts/{SCRIPT_NAME}/versions')
if code == 200 and data.get('success'):
    items = data.get('result', {}).get('items') or data.get('result') or []
    if isinstance(items, list) and items:
        cd = (items[0].get('metadata') or {}).get('compatibility_date') or items[0].get('compatibility_date')
        if cd:
            compat_date = cd
print('compatibility_date =', compat_date)

# 4. 上传新版
script_text = (HERE / 'worker.js').read_text(encoding='utf-8')
req = urllib.request.Request(f'{API}/accounts/{account_id}/workers/scripts/{SCRIPT_NAME}')
req.add_header('Authorization', 'Bearer ' + token)
try:
    status, payload = multipart_upload(script_text, compat_date)
except urllib.error.HTTPError as e:
    print('上传失败 HTTP', e.code, e.read().decode('utf-8')[:600])
    sys.exit(1)
if status in (200, 201):
    print('✅ 已更新', SCRIPT_NAME, '（绑定原样继承，cron 不变）')
else:
    print('上传返回异常：', status, json.dumps(payload, ensure_ascii=False)[:600])
    sys.exit(1)
