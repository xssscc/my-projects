import json,urllib.request,re,sys,time,os,base64
COUNTRIES=['JP','KR','US','CA','VN','TH','MX','RU']
MAXN={'JP':8,'KR':6}
def get(url,timeout=30):
    req=urllib.request.Request(url,headers={'User-Agent':'Mozilla/5.0'})
    return urllib.request.urlopen(req,timeout=timeout).read()
def purity(ip):
    try:
        d=json.loads(get(f'https://api.ipquery.io/{ip}',15))
        r=d.get('risk') or {}
        if r.get('is_datacenter') or r.get('is_proxy') or r.get('is_vpn') or r.get('is_tor'): return None
        risk=r.get('risk_score',999)
        if risk>10: return None
        a=json.loads(get(f'http://ip-api.com/json/{ip}?fields=status,countryCode,isp,proxy,hosting,mobile',15))
        if a.get('hosting'): return None
        page=get(f'https://scamalytics.com/ip/{ip}',15).decode('utf-8','ignore')
        m=re.search(r'Fraud Score:\s*(\d+)',page)
        if not m or int(m.group(1))>=30: return None
        return {'fraudScore':risk,'countryCode':(d.get('location') or {}).get('country_code'),'isp':a.get('isp')}
    except Exception:
        return None
def parse_ovpn(text):
    out={}
    for tag in ('ca','cert','key'):
        m=re.search(rf'<{tag}>\r?\n(.*?)</{tag}>',text,re.S)
        if m: out[tag]=m.group(1).strip()
    m=re.search(r'^cipher\s+(\S+)',text,re.M)
    out['cipher']=m.group(1) if m else 'AES-128-CBC'
    m=re.search(r'^auth\s+(\S+)',text,re.M)
    out['auth']=m.group(1) if m else 'SHA1'
    return out
def main():
    idx=json.loads(get('https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/pool/servers.json',60))
    servers=idx['servers'] if isinstance(idx,dict) else idx
    os.makedirs('pools',exist_ok=True)
    for cc in COUNTRIES:
        cands=[s for s in servers if s.get('country_code')==cc and s.get('present_in_latest_source') and (s.get('vpn_probe') or {}).get('last_success_at') and not str(s.get('hostname','')).startswith('public-vpn-')]
        cands.sort(key=lambda s:((s.get('vpn_probe') or {}).get('last_success_at') or '', s.get('speed_bps') or 0),reverse=True)
        seen=set(); picked=[]
        limit=MAXN.get(cc,4)
        for s in cands[:150]:
            ip=s.get('ip') or s.get('server')
            if not ip or ip in seen: continue
            seen.add(ip)
            info=purity(ip)
            if not info: continue
            fraud=info.get('fraudScore',999)
            if info.get('countryCode') and info['countryCode']!=cc: continue
            cfg_path=(s.get('config') or {}).get('path')
            if not cfg_path: continue
            try:
                ovpn=base64.b64decode(json.loads(get('https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/'+cfg_path,30))['openvpn_config_base64']).decode('utf-8','ignore')
            except Exception:
                continue
            parts=parse_ovpn(ovpn)
            if not all(k in parts for k in ('ca','cert','key')): continue
            m=re.search(r'^proto\s+(\S+)',ovpn,re.M)
            if not m or m.group(1)!='tcp': continue
            rm=re.search(r'^remote\s+\S+\s+(\d+)',ovpn,re.M)
            s=dict(s); s['port']=int(rm.group(1)) if rm else (s.get('probe_targets') or [{}])[0].get('port')
            picked.append((s,info,parts))
            print(cc,ip,'fraud',fraud,info.get('isp'))
            if len(picked)>=limit: break
            time.sleep(0.3)
        if len(picked)<2:
            print(cc,'too few clean',len(picked),'keep old pool'); continue
        lines=['proxies:']
        for i,(s,info,parts) in enumerate(picked,1):
            ip=s.get('ip') or s.get('server'); port=s.get('port')
            lines += [f"  - name: {cc}-Clean-{i}-f{info.get('fraudScore')}",
              '    type: openvpn',f'    server: {ip}',f'    port: {port}','    proto: tcp',
              '    username: vpn','    password: vpn',f"    cipher: {parts['cipher']}",f"    auth: {parts['auth']}",
              '    data-ciphers: [AES-128-CBC]','    data-ciphers-fallback: AES-128-CBC','    comp-lzo: "no"','    udp: false']
            for tag in ('ca','cert','key'):
                lines.append(f'    {tag}: |')
                lines += ['      '+l for l in parts[tag].splitlines()]
        open(f'pools/{cc.lower()}.yaml','w').write('\n'.join(lines)+'\n')
        print(cc,'written',len(picked))
if __name__=='__main__': main()
