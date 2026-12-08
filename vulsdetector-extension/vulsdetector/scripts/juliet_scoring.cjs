function findingMatchesOpportunity(finding, opportunity, functionRange, compatibleCwes) {
  if (!compatibleCwes.has(finding.cwe)) return false;
  if (opportunity.label === 'bad') {
    return Number.isInteger(opportunity.line)
      && finding.startLine <= opportunity.line
      && finding.endLine >= opportunity.line;
  }
  return finding.startLine >= functionRange.startLine
    && finding.startLine <= functionRange.endLine;
}

module.exports = { findingMatchesOpportunity };
