import assert from 'node:assert/strict';
import test from 'node:test';
import { generate, parseCSV, sampleCSV } from './src/demo.js';

test('downloaded sample can be imported without changing its feature contract',()=>{
  const rows=parseCSV(sampleCSV());
  assert.equal(rows.length,24);
  assert.ok(rows.every(row=>Number.isInteger(row.fwd_packets)&&row.dst_port<=65535));
});

test('missing features and nonfinite or out-of-range values are rejected',()=>{
  assert.throws(()=>parseCSV('duration_ms,protocol\n1,TCP'),/missing/);
  const sample=sampleCSV();
  const lines=sample.split('\n');
  const header=lines[0].split(',');
  for(const [feature,value] of [['fwd_packets','1.5'],['dst_port','65536'],['duration_ms','Infinity']]){
    const row=lines[1].split(',');row[header.indexOf(feature)]=value;
    assert.throws(()=>parseCSV(lines[0]+'\n'+row.join(',')),/invalid|maximum/);
  }
});

test('demo scores are explicitly synthetic and bounded',()=>{
  for(const row of generate(100)){
    assert.ok(row.risk>=0&&row.risk<=100);
    assert.equal(row.source,'browser-simulation');
    assert.equal(row.provenance,'synthetic');
    assert.equal(row.confidence,null);
  }
});

test('CIC-2018 headers map to the same base feature units',()=>{
  const csv='Dst Port,Flow Duration,Tot Fwd Pkts,Tot Bwd Pkts,TotLen Fwd Pkts,TotLen Bwd Pkts,Pkt Len Mean,Flow IAT Mean,SYN Flag Cnt,RST Flag Cnt,Protocol\n443,1000,2,3,200,300,100,2000,1,0,17';
  const [flow]=parseCSV(csv);
  assert.equal(flow.duration_ms,1);
  assert.equal(flow.iat_mean_ms,2);
  assert.equal(flow.protocol,'UDP');
});
