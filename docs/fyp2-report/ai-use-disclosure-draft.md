# Draft: AI-use disclosure (not yet in the report)

This is your decision. Check your department's FYP rules first. Many
universities now require a statement like this, and some examiners treat an
undisclosed use as misconduct. The report already says the RQ3 hand checks were
done by "the project's AI coding assistant", so the use is partly disclosed
already. A statement makes that consistent.

Where to put it: a short unnumbered section after the Acknowledgements in
`thesis.tex`, or as the last paragraph of Section 3 (Methodology). Pick one
version and change anything that is not accurate. Only you know how the work
was actually split.

## Version A: full (recommended if your rules require disclosure)

```latex
\section*{Use of AI Tools}
AI coding assistants (Anthropic's Claude Code and OpenAI's Codex) were used
during FYP-II to write and refactor parts of the extension and the evaluation
scripts, to run and record experiments, to check candidate unsafe refutations
against their fix commits (Section~\ref{sec:threats}), and to help draft and
edit this report. Language models are also part of the system under study,
as the experimental reviewer, the LLM judge and the repair generator; those
uses are described in Chapters~\ref{ch:approach} and~\ref{ch:experiments}.
The authors designed the research questions and the evidence contract, chose
and reviewed every change, and are responsible for the content. Every
quantitative claim is traced to a repository record (Appendix~\ref{app:records}).
```

## Version B: short

```latex
\section*{Use of AI Tools}
AI coding assistants were used to help implement parts of the software, run
experiments and edit the text of this report. The authors reviewed all
generated material and take responsibility for the content.
```

## Check before inserting

- The tool names. The repository history shows Claude (commit co-author lines)
  and Codex (`docs/PHASE3_CODEX_PROMPT.md`); add any others you used.
- "The authors … reviewed every change". Keep this only if it is true.
- Section and chapter labels: `sec:threats`, `ch:approach`, `ch:experiments`
  and `app:records` exist in the current source.
