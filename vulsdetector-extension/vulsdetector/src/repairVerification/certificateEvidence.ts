import { createHash } from 'node:crypto';
import type { Finding, VerificationCertificate } from '../findingTypes';

const SHA256 = /^[a-f0-9]{64}$/i;

/** A display label, derived from the receipt without changing its digest or verification policy. */
export function describeCertificateEvidence(certificate: Pick<VerificationCertificate, 'witnessStatus'>) {
    const witnessReplayed = certificate.witnessStatus === 'passed';
    return {
        z3Proof: 'not-recorded' as const,
        witnessReplay: witnessReplayed ? 'passed' as const : 'not-recorded' as const,
        label: witnessReplayed ? 'Witness replay passed. No Z3 proof recorded.' : 'No Z3 proof or witness replay recorded.'
    };
}

export function findingExportCertificate(finding: Finding): VerificationCertificate | undefined {
    const verification = finding.explanation?.fix_verification;
    const cert = verification?.certificate;
    const fix = String(finding.explanation?.fix_suggestion || '');
    if (!cert || !fix.trim() || verification?.status !== 'passed' || finding.verificationState === 'blocked') { return undefined; }
    if (cert.version !== 2 || cert.repairPolicyVersion !== 1 || !SHA256.test(cert.certificateSha256 || '')) { return undefined; }
    if (typeof cert.cwe !== 'string' || typeof cert.ruleId !== 'string' || typeof cert.engine !== 'string') { return undefined; }
    if (cert.cwe.toUpperCase() !== String(finding.cwe || '').toUpperCase()
        || cert.ruleId !== finding.ruleId
        || cert.engine.toLowerCase() !== String(finding.engine || '').toLowerCase()) { return undefined; }
    if (cert.syntaxStatus !== 'passed' || cert.scannerStatus !== 'passed' || cert.regressionStatus !== 'passed' || cert.propertyStatus !== 'passed') { return undefined; }
    if (cert.propertyDischarge !== 'bounded-safety-evidenced' && cert.propertyDischarge !== 'origin-rule-discharged') { return undefined; }
    if (!SHA256.test(cert.sourceSha256) || !SHA256.test(cert.patchSha256) || !SHA256.test(cert.certificateSha256)) { return undefined; }
    if (!Array.isArray(cert.assumptions) || !Array.isArray(cert.coverage) || !cert.toolVersions || typeof cert.toolVersions !== 'object') { return undefined; }
    const { certificateSha256, ...body } = cert;
    const digest = createHash('sha256').update(JSON.stringify(body).replace(/\r\n?/g, '\n')).digest('hex');
    return digest === certificateSha256.toLowerCase() ? cert : undefined;
}

export function verificationEvidenceForFinding(finding: Finding) {
    const certificate = findingExportCertificate(finding);
    return certificate ? describeCertificateEvidence(certificate) : undefined;
}

export function findingToHeadlessJson(finding: Finding) {
    const verificationEvidence = verificationEvidenceForFinding(finding);
    return verificationEvidence ? { ...finding, verificationEvidence } : finding;
}
