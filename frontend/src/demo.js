import Papa from 'papaparse';
export const features=['duration_ms','fwd_packets','bwd_packets','fwd_bytes','bwd_bytes','packet_length_mean','iat_mean_ms','syn_count','rst_count','dst_port'];
export const featureNames={duration_ms:'Flow duration (ms)',fwd_packets:'Forward packets',bwd_packets:'Backward packets',fwd_bytes:'Forward bytes',bwd_bytes:'Backward bytes',packet_length_mean:'Mean packet length',iat_mean_ms:'Mean interarrival (ms)',syn_count:'SYN flags',rst_count:'RST flags',dst_port:'Destination port'};
const baselines=[320,24,18,14000,10000,580,8,1,0,443];
let serial=Date.now();
export function assess(flow){
  let prediction='Benign', risk=12, anomaly=.36;
  if(flow.fwd_packets>900 && flow.duration_ms<100){prediction='DoS';risk=97;anomaly=.997;}
  else if(flow.syn_count>0 && flow.bwd_packets===0 && flow.duration_ms<10){prediction='Port scan';risk=83;anomaly=.988;}
  else if([21,22,3389].includes(flow.dst_port)&&flow.rst_count>1){prediction='Brute force';risk=89;anomaly=.984;}
  else if([4444,6667,9001].includes(flow.dst_port)&&flow.duration_ms>10000){prediction='Botnet';risk=93;anomaly=.995;}
  else if(flow.packet_length_mean>1400||flow.fwd_bytes>10000000){prediction='Unknown anomaly';risk=76;anomaly=.991;}
  const reasons=features.map((feature,i)=>({feature,value:flow[feature],baseline:baselines[i],deviation:Math.abs(flow[feature]-baselines[i])/Math.max(1,baselines[i]),direction:flow[feature]>=baselines[i]?'above':'below'})).sort((a,b)=>b.deviation-a.deviation).slice(0,3);
  return {...flow,id:++serial,timestamp:new Date().toISOString(),prediction,risk,anomaly_score:anomaly,confidence:null,severity:risk>=90?'critical':risk>=70?'high':risk>=40?'medium':'low',flagged:prediction!=='Benign',status:'open',label:null,reasons,source:'browser-simulation',provenance:'synthetic'};
}
export function generate(count=80,history=false){
  return Array.from({length:count},(_,i)=>{
    const kind=Math.random();let f={duration_ms:Math.round(150+Math.random()*1200),fwd_packets:Math.round(5+Math.random()*45),bwd_packets:Math.round(5+Math.random()*38),fwd_bytes:Math.round(1500+Math.random()*18000),bwd_bytes:Math.round(2000+Math.random()*22000),packet_length_mean:Math.round(300+Math.random()*700),iat_mean_ms:Math.round(5+Math.random()*20),syn_count:1,rst_count:0,dst_port:Math.random()>.3?443:80,src_ip:`10.0.${1+Math.floor(Math.random()*4)}.${2+Math.floor(Math.random()*250)}`,dst_ip:`192.0.2.${2+Math.floor(Math.random()*28)}`,protocol:'TCP'};
    if(kind>.95)Object.assign(f,{dst_port:443,packet_length_mean:1580,fwd_bytes:15000000});
    else if(kind>.89)Object.assign(f,{duration_ms:26000,dst_port:6667,packet_length_mean:75,iat_mean_ms:600});
    else if(kind>.80)Object.assign(f,{dst_port:22,rst_count:8,fwd_packets:180,packet_length_mean:90});
    else if(kind>.69)Object.assign(f,{duration_ms:2,bwd_packets:0,dst_port:24291,fwd_packets:3,syn_count:3,rst_count:1});
    else if(kind>.57)Object.assign(f,{duration_ms:12,fwd_packets:8400,bwd_packets:3,syn_count:6800,packet_length_mean:64,iat_mean_ms:.001});
    const row=assess(f);if(history)row.timestamp=new Date(Date.now()-(i/count)*55*60*1000).toISOString();return row;
  });
}
const aliases={'Flow Duration':['duration_ms',.001],'Total Fwd Packets':['fwd_packets',1],'Total Backward Packets':['bwd_packets',1],'Total Length of Fwd Packets':['fwd_bytes',1],'Total Length of Bwd Packets':['bwd_bytes',1],'Packet Length Mean':['packet_length_mean',1],'Flow IAT Mean':['iat_mean_ms',.001],'SYN Flag Count':['syn_count',1],'RST Flag Count':['rst_count',1],'Destination Port':['dst_port',1]};
const integers=['fwd_packets','bwd_packets','fwd_bytes','bwd_bytes','syn_count','rst_count','dst_port'];
export function parseCSV(text){
  const parsed=Papa.parse(text,{header:true,skipEmptyLines:'greedy',transformHeader:h=>h.trim()});
  if(parsed.errors.length)throw Error(parsed.errors[0].message);
  if(!parsed.data.length)throw Error('The CSV contains no data rows.');
  if(parsed.data.length>2000)throw Error('Use at most 2,000 rows per batch.');
  return parsed.data.map((row,index)=>{
    const external={'Dst Port':['dst_port',1],'Tot Fwd Pkts':['fwd_packets',1],'Tot Bwd Pkts':['bwd_packets',1],'TotLen Fwd Pkts':['fwd_bytes',1],'TotLen Bwd Pkts':['bwd_bytes',1],'Pkt Len Mean':['packet_length_mean',1],'SYN Flag Cnt':['syn_count',1],'RST Flag Cnt':['rst_count',1]};
    for(const [name,[key,scale]] of Object.entries({...aliases,...external}))if(row[key]===undefined&&row[name]!==undefined)row[key]=Number(row[name])*scale;
    const f={};
    for(const key of features){
      if(row[key]===undefined||String(row[key]).trim()==='')throw Error(`Row ${index+2}: missing ${key}.`);
      const n=Number(row[key]);if(!Number.isFinite(n)||n<0||(integers.includes(key)&&!Number.isInteger(n)))throw Error(`Row ${index+2}: invalid ${key}.`);
      const max={duration_ms:1e12,fwd_packets:1e10,bwd_packets:1e10,fwd_bytes:1e15,bwd_bytes:1e15,packet_length_mean:1e7,iat_mean_ms:1e12,syn_count:1e10,rst_count:1e10,dst_port:65535}[key];
      if(n>max)throw Error(`Row ${index+2}: ${key} exceeds its maximum.`);f[key]=n;
    }
    f.src_ip=row.src_ip||'unknown';f.dst_ip=row.dst_ip||'unknown';f.protocol=row.protocol||({6:'TCP',17:'UDP',1:'ICMP'}[row.Protocol])||'OTHER';
    if(!['TCP','UDP','ICMP','OTHER'].includes(f.protocol))throw Error(`Row ${index+2}: invalid protocol.`);
    return f;
  });
}
export function download(name,data,type='application/json'){
  const url=URL.createObjectURL(new Blob([data],{type}));const a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
export function sampleCSV(){return features.join(',')+',src_ip,dst_ip,protocol\n'+generate(24).map(r=>features.map(k=>r[k]).join(',')+`,`+r.src_ip+`,`+r.dst_ip+`,`+r.protocol).join('\n');}
