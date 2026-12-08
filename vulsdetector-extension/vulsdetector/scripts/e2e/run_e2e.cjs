'use strict';
const { run } = require('./lib/harness.cjs');

const tiers = {
    '1': require('./tier1_feature_coverage.cjs'),
    '2': require('./tier2_boundary_corner.cjs'),
    '3': require('./tier3_cross_feature.cjs'),
    '4': require('./tier4_real_world.cjs')
};
const flag = process.argv[2];
const selected = flag?.match(/^--tier=([1-4])$/)?.[1];
if (flag && !selected) {
    console.error('Usage: node scripts/e2e/run_e2e.cjs [--tier=1|2|3|4]');
    process.exitCode = 2;
} else {
    run(tiers, selected).catch(error => { console.error(error); process.exitCode = 1; });
}
