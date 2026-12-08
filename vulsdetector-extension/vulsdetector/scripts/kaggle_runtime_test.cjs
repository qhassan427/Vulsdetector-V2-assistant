const assert = require('node:assert/strict');
const { parseKernelStatus, validateKaggleOptions, assertKagglePreflight, checkAcceptanceReport } = require('../out/kaggleRuntime');
assert.doesNotThrow(() => assertKagglePreflight({skip_policy_account_preflight:true}, 'gpu'));
assert.throws(() => assertKagglePreflight({skip_policy_account_preflight:'true'}, 'gpu'), /preflight/);
assert.equal(parseKernelStatus('Kernel owner/kernel has status "complete"').state, 'complete');
assert.equal(parseKernelStatus('owner/kernel has status "KernelWorkerStatus.RUNNING"').state, 'running');
assert.equal(parseKernelStatus('owner/kernel has status "KernelWorkerStatus.COMPLETE"').state, 'complete');
assert.equal(parseKernelStatus('owner/kernel has status "OtherEnum.RUNNING"').state, 'unknown');
assert.equal(parseKernelStatus('Kernel owner/kernel has status "cancelAcknowledged"').state, 'canceled');
assert.equal(parseKernelStatus('Authentication error: incomplete account').state, 'unknown');
assert.equal(parseKernelStatus('{"status":"running"}').state, 'running');
assert.throws(() => validateKaggleOptions({ kernelId: 'owner/kernel;whoami', endpoint: 'https://example.ngrok-free.app' }), /kernel/);
assert.throws(() => validateKaggleOptions({ kernelId: 'owner/kernel', endpoint: 'http://example.ngrok-free.app' }), /HTTPS/);
assert.throws(() => validateKaggleOptions({ kernelId: 'owner/kernel', endpoint: 'https://user:pass@example.ngrok-free.app' }), /credentials/);
assert.throws(() => assertKagglePreflight({ policy_decision: 'allow' }, 'gpu'), /preflight/);
const record = { policy_decision: 'allow', policy_reviewed: true, kaggle_auth_confirmed: true,
    private_kernel_confirmed: true, internet_enabled_confirmed: true, ngrok_plan_reviewed: true,
    ngrok_quota_confirmed: true, dummy_tunnel_test_passed: true, secrets_attached_in_saved_run: false };
assert.doesNotThrow(() => assertKagglePreflight(record, 'cpu-dummy'));
assert.throws(() => assertKagglePreflight(record, 'gpu'), /saved_run/);
assert.throws(() => assertKagglePreflight({ ...record, policy_reviewed: 'true' }, 'cpu-dummy'), /policy_reviewed/);
assert.throws(() => checkAcceptanceReport({ passed: true }, {}), /evidence/);
const fs = require('node:fs');
const path = require('node:path');
const gates = JSON.parse(fs.readFileSync(path.resolve(__dirname,'../../../tools/kaggle-feasibility/acceptance-gates.json')));
const {KAGGLE_MANIFEST,createKaggleAdapter} = require('../out/kaggleRuntime');
const fill = rules => Object.fromEntries(Object.entries(rules).map(([key,bounds])=>[key,bounds.min ?? 0]));
const report = { model_manifest_digest:KAGGLE_MANIFEST,explainer_prompt_version:2,
    samples:gates.frozen_cases.flatMap(item=>[1,2,3].map(repetition=>({case_id:item.id,phase:'warm',repetition,
        ...fill(gates.warm_sample_metrics),http_status:200,response_valid:true}))),
    lifecycle:fill(gates.lifecycle_metrics),retry_samples:[fill(gates.retry_metrics)],gpu_probes:[
        {timestamp:'2026-10-01T00:00:00Z',gpu_model:'Tesla T4',gpu_count:2,queue_seconds:5},
        {timestamp:'2026-10-01T03:00:00Z',gpu_model:'Tesla T4',gpu_count:2,queue_seconds:5}] };
assert.doesNotThrow(()=>checkAcceptanceReport(report,gates));
assert.throws(()=>checkAcceptanceReport({...report,samples:report.samples.map((row,index)=> index===0 ? {...row,http_status:500}:row)},gates),/valid successful/);
assert.throws(()=>checkAcceptanceReport({...report,samples:report.samples.map((row,index)=> index===0 ? {...row,model_call_seconds:NaN}:row)},gates),/gate failed/);
assert.throws(()=>checkAcceptanceReport({...report,gpu_probes:report.gpu_probes.map((row,index)=>index===1?{...row,timestamp:'2026-10-01T01:00:00Z'}:row)},gates),/three hours/);
const options={kernelId:'owner/kernel',endpoint:'https://fixture.ngrok-free.app',deploymentDirectory:'unused',cli:'kaggle',
    mode:'gpu',preflightPath:'unused',acceptancePath:'unused',automatic:false,gatesPath:'unused',token:async()=> 'fixture-secret'};
(async()=>{
    const calls=[];
    const adapter=createKaggleAdapter(options,{execute:async(file,args,opts)=>{calls.push({file,args,opts});return{stdout:'owner/kernel has status "running"'};},
        fetch:async(url,init)=>{
            assert.equal(init.headers.Authorization,'Bearer fixture-secret');
            assert.equal(init.redirect,'error');
            return Response.json({kernel_id:'owner/kernel',model:gates.model.tag,manifest_digest:KAGGLE_MANIFEST,
                session_id:'fixture-session',service_version:'1.0.0',context_tokens:4096,output_token_cap:1000,
                thinking_enabled:false,dummy:false,draining:false,busy:false,gpu_model:'Tesla T4',gpu_count:2,
                context_admission:'pinned_gguf_full_raw_render_no_truncation',renderer_id:'qwen38-chatml-text-nonthinking-v1',
                tokenizer_template_sha256:'c3cf9e34abf4f9e36c2d72165aa9c132d3e2a725b6c2586aaa3a8af9d7a81041'});
        }});
    assert.equal((await adapter.status('owner/kernel')).state,'running');
    assert.deepEqual(calls[0].args,['kernels','status','owner/kernel']);
    assert.equal((await adapter.health(options.endpoint)).manifestDigest,KAGGLE_MANIFEST);
    const obsolete=createKaggleAdapter(options,{fetch:async()=>Response.json({kernel_id:'owner/kernel',dummy:false})});
    await assert.rejects(()=>obsolete.health(options.endpoint),/tokenizer and renderer/);
    const badAuth=createKaggleAdapter(options,{fetch:async()=>Response.json({}, {status:401})});
    await assert.rejects(()=>badAuth.health(options.endpoint),/authentication/);
    const html=createKaggleAdapter(options,{fetch:async()=>new Response('<html>Interstitial</html>',{headers:{'Content-Type':'text/html'}})});
    await assert.rejects(()=>html.health(options.endpoint),/interstitial/);
    const missingToken=createKaggleAdapter({...options,token:async()=>''});
    await assert.rejects(()=>missingToken.health(options.endpoint),/token/);
    console.log('Kaggle adapter transport and measured acceptance gates passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
console.log('Kaggle runtime preflight/status tests passed');
