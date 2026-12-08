/**
 * @name Interior pointer accepted by custom deallocator
 * @description A custom allocator that uses division to map a pointer to an allocation slot without checking if the pointer is perfectly aligned to the start of the object may allow freeing arbitrary offsets (interior pointers), leading to heap corruption.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id vulsdetector/cpp/interior-pointer-deallocation
 * @tags security
 *       external/cwe/cwe-761
 */

import cpp
import semmle.code.cpp.models.interfaces.Deallocation

class PointerDivision extends DivExpr {
    PointerDivision() {
        this.getEnclosingFunction() instanceof DeallocationFunction
    }
}

predicate isAlignmentGuarded(PointerDivision div) {
    exists(RemExpr rem, IfStmt ifStmt |
        rem.getEnclosingFunction() = div.getEnclosingFunction() and
        // The remainder operation must operate on the same left operand as the division
        rem.getLeftOperand().getFullyConverted().(Expr) = div.getLeftOperand().getFullyConverted().(Expr) and
        // And the guard must control the division block
        ifStmt.getEnclosingFunction() = div.getEnclosingFunction() and
        ifStmt.getCondition().getAChild*() = rem
    )
}

from PointerDivision div, DeallocationFunction dealloc
where
    div.getEnclosingFunction() = dealloc
    and not isAlignmentGuarded(div)
select div, "This index calculation in a deallocator does not check for remainder/alignment, allowing interior pointer frees."
