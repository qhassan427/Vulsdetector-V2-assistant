/**
 * @name Duplicate free-list insertion
 * @description A pointer returned to an allocator is inserted into an intrusive free-list without checking if it is already free, which can lead to double-free vulnerabilities.
 * @kind problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision medium
 * @id vulsdetector/cpp/duplicate-free-list-insertion
 * @tags security
 *       external/cwe/cwe-415
 */

import cpp
import semmle.code.cpp.models.interfaces.Deallocation

class FreeListInsertion extends AssignExpr {
    FreeListInsertion() {
        // e.g., node->next = free_list; free_list = node;
        this.getLValue() instanceof FieldAccess or
        this.getLValue() instanceof VariableAccess
    }
}

predicate hasStateCheckGuard(FreeListInsertion insertion) {
    exists(IfStmt ifStmt |
        ifStmt.getEnclosingFunction() = insertion.getEnclosingFunction() and
        (
            ifStmt.getCondition().getAChild*() instanceof ArrayExpr or
            ifStmt.getCondition().getAChild*() instanceof BitwiseAndExpr or
            ifStmt.getCondition().getAChild*() instanceof EqualityOperation
        )
    )
}

from FreeListInsertion insertion, DeallocationFunction dealloc
where
    insertion.getEnclosingFunction() = dealloc
    and (
        // node->next = freeList
        insertion.getLValue().(FieldAccess).getTarget().getName().regexpMatch("(?i).*next.*") or
        // freeList = node
        insertion.getLValue().(VariableAccess).getTarget().getName().regexpMatch("(?i).*free_?list.*")
    )
    and not hasStateCheckGuard(insertion)
select insertion, "This free-list insertion is not guarded by a state check, potentially allowing double-free."
