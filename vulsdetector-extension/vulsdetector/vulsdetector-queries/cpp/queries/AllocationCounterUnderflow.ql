/**
 * @name Allocation-state counter underflow
 * @description Decrementing an unsigned allocation state counter without proving it is strictly positive or the corresponding slot is allocated may lead to integer underflow.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.0
 * @precision medium
 * @id vulsdetector/cpp/allocation-counter-underflow
 * @tags security
 *       external/cwe/cwe-191
 */

import cpp
import semmle.code.cpp.models.interfaces.Deallocation

class CounterDecrement extends CrementOperation {
    CounterDecrement() {
        this.getEnclosingFunction() instanceof DeallocationFunction and
        this instanceof DecrementOperation and
        this.getOperand().getType().(IntegralType).isUnsigned()
    }
}

predicate isGuardedAgainstUnderflow(CounterDecrement dec) {
    exists(IfStmt ifStmt, VariableAccess access |
        // The guard must check the same variable being decremented
        access = dec.getOperand() and
        ifStmt.getEnclosingFunction() = dec.getEnclosingFunction() and
        ifStmt.getCondition().getAChild*() = access.getTarget().getAnAccess()
    )
    or
    exists(IfStmt ifStmt, ArrayExpr bitmapCheck |
        // Or check an allocation bitmap array
        ifStmt.getEnclosingFunction() = dec.getEnclosingFunction() and
        ifStmt.getCondition().getAChild*() = bitmapCheck
    )
}

from CounterDecrement dec, DeallocationFunction dealloc
where
    dec.getEnclosingFunction() = dealloc
    and not isGuardedAgainstUnderflow(dec)
select dec, "This unsigned allocation counter is decremented without a prior bounds or state check, risking integer underflow."
