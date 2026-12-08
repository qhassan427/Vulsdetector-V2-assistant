'use strict';

/**
 * Independent zero-dependency OASIS SARIF 2.1.0 + GitHub Code Scanning schema validator.
 * Derived directly from OASIS SARIF Version 2.1.0 (§3.13-§3.57) and GitHub Code Scanning docs.
 *
 * Profiles:
 *   - 'vulsdetector-export' (default): OASIS 2.1.0 + strict GitHub Code Scanning + POSIX relative URIs
 *   - 'oasis-generic': OASIS 2.1.0 structural validity permitting external tool idioms
 *                      (file:// / absolute URIs, rank: -1, omitted invocations/level)
 */

const VALID_LEVELS = new Set(['error', 'warning', 'note', 'none']);
const VALID_COLUMN_KINDS = new Set(['utf16CodeUnits', 'unicodeCodePoints']);
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const SECURITY_SEVERITY_RE = /^(?:10(?:\.0+)?|[0-9](?:\.[0-9]+)?)$/;
const EXPORT_SCHEMA_RE = /^https:\/\/.*sarif.*2\.1\.0/i;
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/;
const URI_SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]*:/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

function isPlainObject(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNonEmptyString(value) {
    return typeof value === 'string' && value.trim().length > 0;
}

/**
 * Validate strict POSIX relative URI required by VulsDetector export & GitHub Code Scanning.
 * @param {unknown} uri
 * @returns {{ valid: boolean, reason?: string }}
 */
function isValidPosixRelativeUri(uri) {
    if (typeof uri !== 'string' || uri.trim().length === 0) {
        return { valid: false, reason: 'URI must be a non-empty non-whitespace string' };
    }
    if (CONTROL_CHAR_RE.test(uri)) {
        return { valid: false, reason: 'URI must not contain control characters, DEL, or NUL bytes' };
    }
    if (uri.startsWith('/')) {
        return { valid: false, reason: 'URI must be relative (leading "/" forbidden)' };
    }
    if (WINDOWS_DRIVE_RE.test(uri)) {
        return { valid: false, reason: 'URI must not contain a Windows drive prefix' };
    }
    if (URI_SCHEME_RE.test(uri)) {
        return { valid: false, reason: 'URI must not contain a scheme (e.g. file:// or http://)' };
    }
    if (uri.includes('\\')) {
        return { valid: false, reason: 'URI must use POSIX forward slashes ("\\" forbidden)' };
    }
    if (uri.startsWith('./')) {
        return { valid: false, reason: 'URI must be normalized (leading "./" forbidden)' };
    }
    if (uri.endsWith('/')) {
        return { valid: false, reason: 'URI must not end with a trailing "/"' };
    }
    if (uri.includes('//')) {
        return { valid: false, reason: 'URI must not contain empty "//" segments' };
    }
    const segments = uri.split('/');
    if (segments.includes('..') || segments.includes('.')) {
        return { valid: false, reason: 'URI must not contain ".." or "." path segments' };
    }
    return { valid: true };
}

function validateRegion(region, prefix, errors) {
    if (!isPlainObject(region)) {
        errors.push(`${prefix} must be an object`);
        return;
    }
    if (!Number.isInteger(region.startLine) || region.startLine < 1) {
        errors.push(`${prefix}.startLine must be an integer >= 1 (got ${JSON.stringify(region.startLine)})`);
    }
    if (region.endLine !== undefined) {
        if (!Number.isInteger(region.endLine) || region.endLine < 1) {
            errors.push(`${prefix}.endLine must be an integer >= 1 (got ${JSON.stringify(region.endLine)})`);
        } else if (Number.isInteger(region.startLine) && region.endLine < region.startLine) {
            errors.push(`${prefix}.endLine (${region.endLine}) must be >= startLine (${region.startLine})`);
        }
    }
    if (region.startColumn !== undefined) {
        if (!Number.isInteger(region.startColumn) || region.startColumn < 1) {
            errors.push(`${prefix}.startColumn must be an integer >= 1 (got ${JSON.stringify(region.startColumn)})`);
        }
    }
    if (region.endColumn !== undefined) {
        if (!Number.isInteger(region.endColumn) || region.endColumn < 1) {
            errors.push(`${prefix}.endColumn must be an integer >= 1 (got ${JSON.stringify(region.endColumn)})`);
        } else {
            const sameLine = region.endLine === undefined || region.endLine === region.startLine;
            if (sameLine && Number.isInteger(region.startColumn) && region.endColumn < region.startColumn) {
                errors.push(`${prefix}.endColumn (${region.endColumn}) must be >= startColumn (${region.startColumn}) on same line`);
            }
        }
    }
}

function validateArtifactLocation(artifactLocation, prefix, isExport, errors) {
    if (!isPlainObject(artifactLocation)) {
        errors.push(`${prefix} must be an object`);
        return;
    }
    if (typeof artifactLocation.uri !== 'string' || artifactLocation.uri.trim().length === 0) {
        errors.push(`${prefix}.uri must be a non-empty non-whitespace string`);
        return;
    }
    if (isExport) {
        const uriCheck = isValidPosixRelativeUri(artifactLocation.uri);
        if (!uriCheck.valid) {
            errors.push(`${prefix}.uri invalid POSIX relative URI (${JSON.stringify(artifactLocation.uri)}): ${uriCheck.reason}`);
        }
    } else if (CONTROL_CHAR_RE.test(artifactLocation.uri)) {
        errors.push(`${prefix}.uri contains control characters`);
    }
}

function validateMessage(message, prefix, isExport, errors) {
    if (!isPlainObject(message)) {
        errors.push(`${prefix} must be an object`);
        return;
    }
    if (isExport) {
        if (!isNonEmptyString(message.text)) {
            errors.push(`${prefix}.text must be a non-empty string`);
        }
    } else if (!isNonEmptyString(message.text) && !isNonEmptyString(message.id)) {
        errors.push(`${prefix} must provide non-empty text or id`);
    }
}

function validatePhysicalLocation(phys, prefix, isExport, requireRegion, errors) {
    if (!isPlainObject(phys)) {
        errors.push(`${prefix} must be an object`);
        return;
    }
    validateArtifactLocation(phys.artifactLocation, `${prefix}.artifactLocation`, isExport, errors);
    if (phys.region !== undefined) {
        validateRegion(phys.region, `${prefix}.region`, errors);
    } else if (requireRegion) {
        errors.push(`${prefix}.region is required`);
    }
}

function validateRank(rank, prefix, isExport, errors) {
    if (typeof rank !== 'number' || !Number.isFinite(rank)) {
        errors.push(`${prefix} must be a finite number (got ${JSON.stringify(rank)})`);
        return;
    }
    if (isExport) {
        if (rank < 0 || rank > 100) {
            errors.push(`${prefix} must be within [0, 100] in export profile (got ${rank})`);
        }
    } else if (rank !== -1 && (rank < 0 || rank > 100)) {
        errors.push(`${prefix} must be -1 or within [0, 100] (got ${rank})`);
    }
}

function validateTaxaArray(taxa, prefix, errors) {
    if (!Array.isArray(taxa)) {
        errors.push(`${prefix} must be an array`);
        return;
    }
    taxa.forEach((taxon, idx) => {
        const tp = `${prefix}[${idx}]`;
        if (!isPlainObject(taxon)) {
            errors.push(`${tp} must be an object`);
            return;
        }
        const hasId = isNonEmptyString(taxon.id);
        const hasIndex = Number.isInteger(taxon.index) && taxon.index >= 0;
        if (!hasId && !hasIndex) {
            errors.push(`${tp} must have a non-empty string id or non-negative integer index`);
        }
        if (taxon.toolComponent !== undefined) {
            if (!isPlainObject(taxon.toolComponent) || !isNonEmptyString(taxon.toolComponent.name)) {
                errors.push(`${tp}.toolComponent.name must be a non-empty string`);
            }
        }
    });
}

function validateRule(rule, prefix, isExport, errors, seenRuleIds) {
    if (!isPlainObject(rule)) {
        errors.push(`${prefix} must be an object`);
        return;
    }
    if (!isNonEmptyString(rule.id)) {
        errors.push(`${prefix}.id must be a non-empty string`);
    } else if (seenRuleIds.has(rule.id)) {
        errors.push(`${prefix}.id duplicate rule id: ${JSON.stringify(rule.id)}`);
    } else {
        seenRuleIds.add(rule.id);
    }

    if (isExport) {
        if (!isPlainObject(rule.shortDescription) || !isNonEmptyString(rule.shortDescription.text)) {
            errors.push(`${prefix}.shortDescription.text must be a non-empty string`);
        }
    } else if (rule.shortDescription !== undefined) {
        if (!isPlainObject(rule.shortDescription) || typeof rule.shortDescription.text !== 'string') {
            errors.push(`${prefix}.shortDescription.text must be a string`);
        }
    }

    for (const descKey of ['fullDescription', 'help']) {
        if (rule[descKey] !== undefined) {
            if (!isPlainObject(rule[descKey]) || typeof rule[descKey].text !== 'string') {
                errors.push(`${prefix}.${descKey}.text must be a string`);
            }
            if (rule[descKey] && rule[descKey].markdown !== undefined && typeof rule[descKey].markdown !== 'string') {
                errors.push(`${prefix}.${descKey}.markdown must be a string`);
            }
        }
    }

    if (rule.defaultConfiguration !== undefined) {
        if (!isPlainObject(rule.defaultConfiguration)) {
            errors.push(`${prefix}.defaultConfiguration must be an object`);
        } else {
            if (rule.defaultConfiguration.level !== undefined && !VALID_LEVELS.has(rule.defaultConfiguration.level)) {
                errors.push(`${prefix}.defaultConfiguration.level invalid: ${JSON.stringify(rule.defaultConfiguration.level)}`);
            }
            if (rule.defaultConfiguration.rank !== undefined) {
                validateRank(rule.defaultConfiguration.rank, `${prefix}.defaultConfiguration.rank`, false, errors);
            }
        }
    }

    if (rule.relationships !== undefined) {
        if (!Array.isArray(rule.relationships)) {
            errors.push(`${prefix}.relationships must be an array`);
        } else {
            rule.relationships.forEach((rel, idx) => {
                const rp = `${prefix}.relationships[${idx}]`;
                if (!isPlainObject(rel) || !isPlainObject(rel.target)) {
                    errors.push(`${rp}.target must be an object`);
                    return;
                }
                const hasId = isNonEmptyString(rel.target.id);
                const hasIndex = Number.isInteger(rel.target.index) && rel.target.index >= 0;
                if (!hasId && !hasIndex) {
                    errors.push(`${rp}.target must specify non-empty id or non-negative integer index`);
                }
            });
        }
    }

    if (rule.properties !== undefined) {
        if (!isPlainObject(rule.properties)) {
            errors.push(`${prefix}.properties must be an object`);
        } else {
            if (rule.properties.tags !== undefined) {
                if (!Array.isArray(rule.properties.tags)) {
                    errors.push(`${prefix}.properties.tags must be an array of strings`);
                } else {
                    rule.properties.tags.forEach((tag, idx) => {
                        if (!isNonEmptyString(tag)) {
                            errors.push(`${prefix}.properties.tags[${idx}] must be a non-empty string`);
                        }
                    });
                }
            }
            if (Object.prototype.hasOwnProperty.call(rule.properties, 'security-severity')) {
                const secSev = rule.properties['security-severity'];
                if (typeof secSev !== 'string' || !SECURITY_SEVERITY_RE.test(secSev)) {
                    errors.push(`${prefix}.properties["security-severity"] must be a decimal string in "0.0".."10.0" (got ${typeof secSev}: ${JSON.stringify(secSev)})`);
                }
            }
        }
    }
}

function validateCodeFlows(codeFlows, prefix, isExport, errors) {
    if (!Array.isArray(codeFlows)) {
        errors.push(`${prefix} must be an array`);
        return;
    }
    codeFlows.forEach((cf, cIdx) => {
        const cfp = `${prefix}[${cIdx}]`;
        if (!isPlainObject(cf) || !Array.isArray(cf.threadFlows) || cf.threadFlows.length === 0) {
            errors.push(`${cfp}.threadFlows must be a non-empty array`);
            return;
        }
        cf.threadFlows.forEach((tf, tIdx) => {
            const tfp = `${cfp}.threadFlows[${tIdx}]`;
            if (!isPlainObject(tf) || !Array.isArray(tf.locations) || tf.locations.length === 0) {
                errors.push(`${tfp}.locations must be a non-empty array`);
                return;
            }
            tf.locations.forEach((tfl, lIdx) => {
                const lfp = `${tfp}.locations[${lIdx}]`;
                if (!isPlainObject(tfl) || !isPlainObject(tfl.location)) {
                    errors.push(`${lfp}.location must be an object`);
                    return;
                }
                if (tfl.location.physicalLocation !== undefined) {
                    validatePhysicalLocation(tfl.location.physicalLocation, `${lfp}.location.physicalLocation`, isExport, isExport, errors);
                } else if (isExport) {
                    errors.push(`${lfp}.location.physicalLocation is required in export profile`);
                }
                if (tfl.location.message !== undefined) {
                    validateMessage(tfl.location.message, `${lfp}.location.message`, false, errors);
                }
            });
        });
    });
}

function validateFixes(fixes, prefix, isExport, errors) {
    if (!Array.isArray(fixes) || fixes.length === 0) {
        errors.push(`${prefix} when present must be a non-empty array`);
        return;
    }
    fixes.forEach((fix, fIdx) => {
        const fp = `${prefix}[${fIdx}]`;
        if (!isPlainObject(fix)) {
            errors.push(`${fp} must be an object`);
            return;
        }
        if (isExport) {
            if (!isPlainObject(fix.description) || !isNonEmptyString(fix.description.text)) {
                errors.push(`${fp}.description.text must be a non-empty string`);
            }
        } else if (fix.description !== undefined) {
            validateMessage(fix.description, `${fp}.description`, false, errors);
        }

        if (!Array.isArray(fix.artifactChanges) || fix.artifactChanges.length === 0) {
            errors.push(`${fp}.artifactChanges must be a non-empty array`);
            return;
        }
        fix.artifactChanges.forEach((ac, aIdx) => {
            const acp = `${fp}.artifactChanges[${aIdx}]`;
            if (!isPlainObject(ac)) {
                errors.push(`${acp} must be an object`);
                return;
            }
            validateArtifactLocation(ac.artifactLocation, `${acp}.artifactLocation`, isExport, errors);
            if (!Array.isArray(ac.replacements) || ac.replacements.length === 0) {
                errors.push(`${acp}.replacements must be a non-empty array`);
                return;
            }
            ac.replacements.forEach((rep, rIdx) => {
                const rp = `${acp}.replacements[${rIdx}]`;
                if (!isPlainObject(rep)) {
                    errors.push(`${rp} must be an object`);
                    return;
                }
                validateRegion(rep.deletedRegion, `${rp}.deletedRegion`, errors);
                if (rep.insertedContent !== undefined) {
                    if (!isPlainObject(rep.insertedContent) || typeof rep.insertedContent.text !== 'string') {
                        errors.push(`${rp}.insertedContent.text must be a string`);
                    }
                }
            });
        });
    });
}

function validateInvocations(invocations, prefix, isExport, errors) {
    if (!Array.isArray(invocations)) {
        errors.push(`${prefix} must be an array`);
        return;
    }
    if (isExport && invocations.length === 0) {
        errors.push(`${prefix} must have length >= 1 in export profile`);
        return;
    }
    invocations.forEach((inv, idx) => {
        const ip = `${prefix}[${idx}]`;
        if (!isPlainObject(inv)) {
            errors.push(`${ip} must be an object`);
            return;
        }
        if (typeof inv.executionSuccessful !== 'boolean') {
            errors.push(`${ip}.executionSuccessful must be a boolean`);
        }
        if (inv.toolExecutionNotifications !== undefined) {
            if (!Array.isArray(inv.toolExecutionNotifications)) {
                errors.push(`${ip}.toolExecutionNotifications must be an array`);
            } else {
                inv.toolExecutionNotifications.forEach((notif, nIdx) => {
                    const np = `${ip}.toolExecutionNotifications[${nIdx}]`;
                    if (!isPlainObject(notif)) {
                        errors.push(`${np} must be an object`);
                        return;
                    }
                    validateMessage(notif.message, `${np}.message`, false, errors);
                    if (notif.level !== undefined && !VALID_LEVELS.has(notif.level)) {
                        errors.push(`${np}.level invalid: ${JSON.stringify(notif.level)}`);
                    }
                });
            }
        }
        if (inv.properties !== undefined && !isPlainObject(inv.properties)) {
            errors.push(`${ip}.properties must be an object`);
        }
    });
}

/**
 * Validate a SARIF 2.1.0 log object.
 * @param {unknown} log
 * @param {{ profile?: 'vulsdetector-export' | 'oasis-generic', enforceGitHubLimits?: boolean }} [options]
 * @returns {{ valid: boolean, errors: string[], warnings: string[] }}
 */
function validateSarifLog(log, options = {}) {
    const profile = options.profile || 'vulsdetector-export';
    if (profile !== 'vulsdetector-export' && profile !== 'oasis-generic') {
        throw new Error(`Unknown SARIF validation profile: ${String(profile)}`);
    }
    const isExport = profile === 'vulsdetector-export';
    const enforceGitHubLimits = Boolean(options.enforceGitHubLimits);
    const errors = [];
    const warnings = [];

    const limitTarget = enforceGitHubLimits ? errors : warnings;

    if (!isPlainObject(log)) {
        errors.push('SARIF root must be a plain JSON object');
        return { valid: false, errors, warnings };
    }

    if (log.version !== '2.1.0') {
        errors.push(`SARIF version must be "2.1.0" (got ${JSON.stringify(log.version)})`);
    }

    if (isExport) {
        if (typeof log.$schema !== 'string' || !EXPORT_SCHEMA_RE.test(log.$schema)) {
            errors.push(`SARIF $schema must match /^https:\\/\\/.*sarif.*2\\.1\\.0/i (got ${JSON.stringify(log.$schema)})`);
        }
    } else if (log.$schema !== undefined && typeof log.$schema !== 'string') {
        errors.push('SARIF $schema when present must be a string');
    }

    if (!Array.isArray(log.runs)) {
        errors.push('SARIF runs must be an array');
        return { valid: false, errors, warnings };
    }
    if (isExport && log.runs.length === 0) {
        errors.push('SARIF runs must contain at least 1 run');
    } else if (!isExport && log.runs.length === 0) {
        warnings.push('SARIF runs array is empty');
    }
    if (log.runs.length > 20) {
        limitTarget.push(`SARIF runs count (${log.runs.length}) exceeds GitHub Code Scanning limit of 20`);
    }

    log.runs.forEach((run, runIdx) => {
        const rp = `runs[${runIdx}]`;
        if (!isPlainObject(run)) {
            errors.push(`${rp} must be an object`);
            return;
        }
        if (run.columnKind !== undefined && !VALID_COLUMN_KINDS.has(run.columnKind)) {
            errors.push(`${rp}.columnKind invalid: ${JSON.stringify(run.columnKind)}`);
        }

        const rules = [];
        const ruleIdSet = new Set();

        if (!isPlainObject(run.tool) || !isPlainObject(run.tool.driver)) {
            errors.push(`${rp}.tool.driver must be an object`);
        } else {
            const driver = run.tool.driver;
            if (!isNonEmptyString(driver.name)) {
                errors.push(`${rp}.tool.driver.name must be a non-empty string`);
            }
            if (driver.semanticVersion !== undefined) {
                if (typeof driver.semanticVersion !== 'string' || !SEMVER_RE.test(driver.semanticVersion)) {
                    errors.push(`${rp}.tool.driver.semanticVersion must be valid SemVer 2.0 (got ${JSON.stringify(driver.semanticVersion)})`);
                }
            }
            if (isExport) {
                const hasVersion = isNonEmptyString(driver.version);
                const hasSemVer = typeof driver.semanticVersion === 'string' && SEMVER_RE.test(driver.semanticVersion);
                if (!hasVersion && !hasSemVer) {
                    errors.push(`${rp}.tool.driver must specify non-empty version or valid semanticVersion`);
                }
            }

            if (driver.rules !== undefined) {
                if (!Array.isArray(driver.rules)) {
                    errors.push(`${rp}.tool.driver.rules must be an array`);
                } else {
                    if (driver.rules.length > 25000) {
                        limitTarget.push(`${rp}.tool.driver.rules count (${driver.rules.length}) exceeds GitHub limit of 25,000`);
                    }
                    driver.rules.forEach((rule, rIdx) => {
                        rules.push(rule);
                        validateRule(rule, `${rp}.tool.driver.rules[${rIdx}]`, isExport, errors, ruleIdSet);
                    });
                }
            } else if (isExport) {
                errors.push(`${rp}.tool.driver.rules is required in export profile`);
            }
        }

        if (run.taxonomies !== undefined) {
            if (!Array.isArray(run.taxonomies)) {
                errors.push(`${rp}.taxonomies must be an array`);
            } else {
                run.taxonomies.forEach((tax, tIdx) => {
                    const tp = `${rp}.taxonomies[${tIdx}]`;
                    if (!isPlainObject(tax) || !isNonEmptyString(tax.name)) {
                        errors.push(`${tp}.name must be a non-empty string`);
                    }
                    if (tax && tax.taxa !== undefined && !Array.isArray(tax.taxa)) {
                        errors.push(`${tp}.taxa must be an array`);
                    }
                });
            }
        }

        if (run.invocations !== undefined) {
            validateInvocations(run.invocations, `${rp}.invocations`, isExport, errors);
        } else if (isExport) {
            errors.push(`${rp}.invocations is required in export profile`);
        }

        if (run.results !== undefined) {
            if (!Array.isArray(run.results)) {
                errors.push(`${rp}.results must be an array`);
            } else {
                if (run.results.length > 5000) {
                    limitTarget.push(`${rp}.results count (${run.results.length}) exceeds GitHub Code Scanning limit of 5,000`);
                }
                run.results.forEach((res, resIdx) => {
                    const rsp = `${rp}.results[${resIdx}]`;
                    if (!isPlainObject(res)) {
                        errors.push(`${rsp} must be an object`);
                        return;
                    }
                    if (isExport) {
                        if (!isNonEmptyString(res.ruleId)) {
                            errors.push(`${rsp}.ruleId must be a non-empty string`);
                        } else if (!ruleIdSet.has(res.ruleId)) {
                            errors.push(`${rsp}.ruleId (${JSON.stringify(res.ruleId)}) is not declared in tool.driver.rules`);
                        }
                    } else if (res.ruleId !== undefined && typeof res.ruleId !== 'string') {
                        errors.push(`${rsp}.ruleId must be a string`);
                    }

                    if (res.ruleIndex !== undefined) {
                        if (!Number.isInteger(res.ruleIndex) || res.ruleIndex < 0 || res.ruleIndex >= rules.length) {
                            errors.push(`${rsp}.ruleIndex (${JSON.stringify(res.ruleIndex)}) out of bounds for driver.rules (len=${rules.length})`);
                        } else if (isNonEmptyString(res.ruleId) && rules[res.ruleIndex] && rules[res.ruleIndex].id !== res.ruleId) {
                            errors.push(`${rsp}.ruleIndex (${res.ruleIndex}) points to rule ${JSON.stringify(rules[res.ruleIndex].id)}, mismatching ruleId ${JSON.stringify(res.ruleId)}`);
                        }
                    }

                    if (isExport) {
                        if (!VALID_LEVELS.has(res.level)) {
                            errors.push(`${rsp}.level must be one of error|warning|note|none (got ${JSON.stringify(res.level)})`);
                        }
                    } else if (res.level !== undefined && !VALID_LEVELS.has(res.level)) {
                        errors.push(`${rsp}.level invalid: ${JSON.stringify(res.level)}`);
                    }

                    validateMessage(res.message, `${rsp}.message`, isExport, errors);

                    if (res.locations !== undefined) {
                        if (!Array.isArray(res.locations)) {
                            errors.push(`${rsp}.locations must be an array`);
                        } else if (isExport && res.locations.length === 0) {
                            errors.push(`${rsp}.locations must be non-empty in export profile`);
                        } else {
                            res.locations.forEach((loc, lIdx) => {
                                const lp = `${rsp}.locations[${lIdx}]`;
                                if (!isPlainObject(loc)) {
                                    errors.push(`${lp} must be an object`);
                                    return;
                                }
                                if (loc.physicalLocation !== undefined) {
                                    validatePhysicalLocation(loc.physicalLocation, `${lp}.physicalLocation`, isExport, isExport, errors);
                                } else if (isExport && lIdx === 0) {
                                    errors.push(`${lp}.physicalLocation is required`);
                                }
                            });
                        }
                    } else if (isExport) {
                        errors.push(`${rsp}.locations is required in export profile`);
                    }

                    if (res.partialFingerprints !== undefined) {
                        if (!isPlainObject(res.partialFingerprints)) {
                            errors.push(`${rsp}.partialFingerprints must be an object`);
                        } else {
                            const entries = Object.entries(res.partialFingerprints);
                            if (isExport && entries.length === 0) {
                                errors.push(`${rsp}.partialFingerprints must have >= 1 entry in export profile`);
                            }
                            for (const [k, v] of entries) {
                                if (!isNonEmptyString(v)) {
                                    errors.push(`${rsp}.partialFingerprints[${JSON.stringify(k)}] must be a non-empty string`);
                                }
                            }
                        }
                    } else if (isExport) {
                        errors.push(`${rsp}.partialFingerprints is required in export profile`);
                    }

                    if (res.rank !== undefined) {
                        validateRank(res.rank, `${rsp}.rank`, isExport, errors);
                    }

                    if (res.taxa !== undefined) {
                        validateTaxaArray(res.taxa, `${rsp}.taxa`, errors);
                    }

                    if (res.codeFlows !== undefined) {
                        validateCodeFlows(res.codeFlows, `${rsp}.codeFlows`, isExport, errors);
                    }

                    if (res.fixes !== undefined) {
                        validateFixes(res.fixes, `${rsp}.fixes`, isExport, errors);
                    }

                    if (res.properties !== undefined && !isPlainObject(res.properties)) {
                        errors.push(`${rsp}.properties must be an object`);
                    }
                });
            }
        } else if (isExport) {
            errors.push(`${rp}.results is required in export profile`);
        }
    });

    return {
        valid: errors.length === 0,
        errors,
        warnings
    };
}

module.exports = {
    VALID_LEVELS,
    VALID_COLUMN_KINDS,
    isValidPosixRelativeUri,
    validateSarifLog
};
