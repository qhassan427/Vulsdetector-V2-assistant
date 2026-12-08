const fs=require('node:fs'),path=require('node:path'),cp=require('node:child_process');
const product='C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector';
const groups={
 numeric:['structural_numeric_test','compiler_target_layout_test','structural_range_loop_test','structural_analysis_test','structural_boundaries_test','structural_review_regression_test','structural_identity_test','structural_legacy_order_test'],
 compiler:['compiler_facts_test','compiler_filtered_ast_test','compiler_source_mapping_test','compiler_snapshot_test','compiler_output_limits_test','function_summaries_test'],
 contracts:['structural_host_test','evidence_contract_test','scan_outcome_test','scan_snapshot_test','scan_snapshot_host_test','recovery_mapping_test','recovery_coordinator_test','recovery_process_budget_test'],
 integration:['adjudication_test','allocation_arithmetic_test','caller_capacity_test','workspace_context_test','constraint_solver_test','g3_s4_host_test','explainer_repair_behavior_test','repair_certification_test']
};
const group=process.argv[2];if(!groups[group])throw Error('Unknown group');
const results=[];fs.mkdirSync(path.join(__dirname,'final-regression'),{recursive:true});
for(const name of groups[group]){
 const start=Date.now(),run=cp.spawnSync(process.execPath,[`scripts/${name}.cjs`],{cwd:product,encoding:'utf8',timeout:180000,maxBuffer:4*1024*1024});
 fs.writeFileSync(path.join(__dirname,'final-regression',name+'.log'),(run.stdout||'')+(run.stderr||'')+(run.error?.stack||''));
 results.push({test:name,exitCode:run.status,error:run.error?.message,durationMs:Date.now()-start});
 console.log(name+': '+(run.status===0?'PASS':'FAIL'));
}
fs.writeFileSync(path.join(__dirname,'final-regression',group+'.json'),JSON.stringify(results,null,2)+'\n');
if(results.some(x=>x.exitCode!==0))process.exitCode=1;
