/**
 * @name Uninitialized allocator metadata
 * @description Allocator metadata (such as bitmaps) allocated without initialization may contain garbage values, causing incorrect allocation tracking or memory corruption.
 * @kind problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision medium
 * @id vulsdetector/cpp/uninitialized-allocation-metadata
 * @tags security
 *       external/cwe/cwe-457
 */

import cpp

class MallocCall extends FunctionCall {
    MallocCall() {
        this.getTarget().hasGlobalOrStdName("malloc") or
        this.getTarget().hasGlobalOrStdName("operator new") or
        this.getTarget().hasGlobalOrStdName("operator new[]")
    }
}

class MetadataVariable extends Variable {
    MetadataVariable() {
        this.getName().regexpMatch(".*(?i)(bitmap|mark|state|flags|meta).*")
    }
}

predicate isInitialized(Variable v) {
    exists(FunctionCall call |
        call.getTarget().hasGlobalOrStdName("memset") and
        call.getArgument(0) = v.getAnAccess()
    ) or
    exists(FunctionCall call |
        call.getTarget().hasGlobalOrStdName("calloc") and
        v.getAnAssignment().getRValue() = call
    )
}

from MetadataVariable v, MallocCall malloc
where
    v.getAnAssignment().getRValue() = malloc and
    not isInitialized(v)
select v.getAnAssignment(), "This allocator metadata is allocated using an uninitialized memory routine."
