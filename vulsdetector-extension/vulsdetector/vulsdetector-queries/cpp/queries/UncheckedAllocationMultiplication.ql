/**
 * @name Unchecked allocation multiplication
 * @description Multiplication used to calculate an allocation size without an overflow guard may result in allocating a buffer that is too small, leading to buffer overflows.
 * @kind problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision high
 * @id vulsdetector/cpp/unchecked-allocation-multiplication
 * @tags security
 *       external/cwe/cwe-190
 */

import cpp
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.models.interfaces.Allocation

class Multiplication extends MulExpr {
    Multiplication() {
        not (this.getLeftOperand().isConstant() and this.getRightOperand().isConstant())
    }
}

predicate rejectingBranchExits(IfStmt ifStmt) {
    exists(ReturnStmt exit |
        exit.getEnclosingFunction() = ifStmt.getEnclosingFunction() and
        ifStmt.getThen().getAChild*() = exit
    )
    or
    exists(ThrowExpr exit |
        exit.getEnclosingFunction() = ifStmt.getEnclosingFunction() and
        ifStmt.getThen().getAChild*() = exit
    )
}

predicate sameRuntimeValue(Expr left, Expr right) {
    left.getFullyConverted() = right.getFullyConverted()
    or
    exists(VariableAccess leftAccess, VariableAccess rightAccess |
        leftAccess = left.getFullyConverted() and
        rightAccess = right.getFullyConverted() and
        leftAccess.getTarget() = rightAccess.getTarget()
    )
}

predicate isOverflowGuarded(Multiplication mul) {
    exists(IfStmt ifStmt, DivExpr division |
        // Same-function presence is insufficient: the rejecting guard's block
        // must dominate the multiplication and its true branch must terminate.
        ifStmt.getEnclosingFunction() = mul.getEnclosingFunction() and
        bbDominates(ifStmt.getBasicBlock(), mul.getBasicBlock()) and
        ifStmt.getLocation().getEndLine() <= mul.getLocation().getStartLine() and
        rejectingBranchExits(ifStmt) and
        ifStmt.getCondition().getAChild*() = division and
        (
            sameRuntimeValue(division.getRightOperand(), mul.getLeftOperand()) or
            sameRuntimeValue(division.getRightOperand(), mul.getRightOperand())
        )
    )
}

module MultiplicationFlowConfig implements DataFlow::ConfigSig {
    predicate isSource(DataFlow::Node source) {
        source.asExpr() instanceof Multiplication
    }
    predicate isSink(DataFlow::Node sink) {
        sink.asExpr() = any(AllocationExpr alloc).getSizeExpr()
    }
}

module MultiplicationFlow = DataFlow::Global<MultiplicationFlowConfig>;

from Multiplication mul, AllocationExpr alloc, DataFlow::Node source, DataFlow::Node sink
where
    source.asExpr() = mul
    and sink.asExpr() = alloc.getSizeExpr()
    and MultiplicationFlow::flow(source, sink)
    and not isOverflowGuarded(mul)
select alloc, "Allocation in " + mul.getEnclosingFunction().getName() +
    " uses an unchecked $@ which may overflow.", mul, "multiplication"
