import type { DataModel } from '../constantFold';
import type { ReadonlyConfig } from '../analysisSettings';

export const DATA_MODELS: readonly DataModel[] = ['unknown', 'ILP32', 'LP64', 'LLP64'];

/**
 * The declared target data model, or `'unknown'`.
 *
 * An unrecognised value falls back to `'unknown'` rather than to a guess: a
 * typo in a setting must not silently grant the analysis widths it was never
 * told it had.
 */
export function configuredDataModelCore(config: ReadonlyConfig): DataModel {
    const declared = config.get<string | undefined>('targetDataModel', undefined);
    return DATA_MODELS.includes(declared as DataModel) ? declared as DataModel : 'unknown';
}
