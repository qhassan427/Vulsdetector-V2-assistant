const fs=require('fs'),path=require('path');const out=path.join(fs.readFileSync(path.join(__dirname,'temporary-build-path.txt'),'utf8').trim(),'out');
const {clusterFindings}=require(path.join(out,'findingClusters.js'));
const f={file:'a.cpp',functionName:'f',ruleId:'r',cwe:'CWE-120',startLine:1,endLine:1};
const results={mixed:clusterFindings([{...f,priorityTier:'proven',priorityScore:100},{...f,priorityTier:'likely',priorityScore:80}]),separate:clusterFindings([{...f,functionName:'proved',priorityTier:'proven',priorityScore:100},{...f,functionName:'likely',priorityTier:'likely',priorityScore:80}])};
fs.writeFileSync(path.join(__dirname,'cluster-tier-probe.json'),JSON.stringify(results,null,2));console.log(JSON.stringify({mixedTier:results.mixed[0].tier,order:results.separate.map(c=>c.tier)}));
