# Where the rules of replacecheck come from

## Read this first

replacecheck asks for two separate proofs, sorts what is left of an old name
into four kinds, and has five answers. These distinctions were worked out from
the DIYAN Sciences, a body of eight sciences by Devaraj S. This page shows which
passage led to which rule, so that anybody can check the step from one to the
other.

It is evidence for one thing only: that a rule has an origin that can be looked
up, or that it has none in the books. It is no evidence

- **that the tool works.** Only the tests in `tests/` and runs on real code say
  something about that.
- **that a rule is worth having.** The README names public sources for some of
  the rules. The others have to prove themselves in use.
- **that the books are right.** What they say is reported here as their author's
  claim. We did not test it. Whoever rejects all of it can still use the tool.
- **that the books speak about names in source files.** They speak about wholes,
  events, organisations and technical systems in general. Applying their
  statements to a source tree is our step, and that step can be wrong.

The books are published under CC BY-NC-ND 4.0. This page, and the rules that
were worked out from the books, are published with the author's permission. The
permission does not say that the derivation is right or that the tool works.

Everything on this page is in our own words, except the sentences in the last
section.

### How to read the references

`X47 47.22` means layer 47 of the book on the dimensional universe, section
47.22. The letters are only short names for the books.

| Code | Book | Layer |
|---|---|---|
| X35 | DIYAN Sciences of Dimensional Universe | 35, -2D: Reduction of Relational Multiplicity |
| X38 | same | 38, -5D: De-Creation and Deconstruction |
| X46 | same | 46, Construction and Deconstruction in the Same Event |
| X47 | same | 47, Creation and Destruction as Simultaneous Reconfiguration |
| X48 | same | 48, External Reconfiguration as +D/-D Coupling |
| X50 | same | 50, Organizational Creation and Structural Dismantling |
| X52 | same | 52, Positive-Negative Cancellation |
| X53 | same | 53, Surviving Operation After Dimensional Cancellation |
| X91 | same | 91, Unified Law of 0D Terminality |
| NE45 | DIYAN Sciences of Nested Energy | 45, Positive-Negative Cancellation and Surviving Operation |
| M74 | DIYAN Sciences of Money | 74, Institutional Lock-In and Reversal Energy (its sections have no numbers) |

## From the books to the steps

| Step | Layer and section | What the layer says, in our words | What was built from it |
|---|---|---|---|
| Two proofs | X47 47.22, 47.23, 47.112; X46 46.43, 46.44 | The end of the old and the start of the new are two results. Neither shows the other, and each has to be settled by itself. | Evidence is collected per name. Exit code 0 needs both halves. |
| Provided and used | X47 47.8, 47.9; X50 50.21 | A whole is held together by the relations that make it work. Parts that merely lie side by side are not the whole. | A name counts as in place only where something provides it and something uses it. |
| The answers | X47 47.14, 47.31 to 47.33, 47.37, 47.93 to 47.97, 47.108; X91 91.88 | Several outcomes are told apart: one follows the other; the old is gone and the new unfinished; the new is finished and the old lingers; both are alive for a while; neither holds together; there is only a decision so far. And what nobody saw running has not been shown to have stopped. | replaced, both running, unchanged, gap, unproven. |
| In doubt, against the claim | X46 46.21, 46.22; X91 91.86, 91.88 | A claim that something was built or ended stays open until its own condition is shown. What only looks like an end is not one. | A doubtful mention may be a use of the old name and is no proof for the new one. It leaves the answer at unproven. |
| Say no more than was read | X47 47.12; X52 52.17; X91 91.9, 91.10 | An ending may be claimed only for as much as really ended. Whoever speaks about the whole has to include every part that matters. | The report names what was read, left out and not read. An unread file forbids the answer replaced. |
| Four kinds of remainder | X53 53.6 to 53.8, 53.22, 53.44 to 53.46, 53.112; NE45 45.6 | What is left is still working, or only standing there, or able to work but idle, or past. Only the first is operation. | in use, left behind, on offer, in words. |
| Counts do not decide | X52 52.21, 52.28; X48 48.72 | The same number before and after can hide a different arrangement. | Numbers enter the answer only as none or some. An allowance names a place and that place's own number. |
| The two belong together | X48 48.13, 48.14, 48.33; X47 47.34 | A removal and a formation are one change only if something connects them. Happening at the same time is not enough. | The user names the pair, the record demands a reason, and the report shows the note that names both, or that there is none. |
| Both may run for a while | X47 47.95, 47.96; M74, the part on the business operating model | Old and new may work side by side in a transition. M74 advises to try the new arrangement next to the old one, and to drop the old one as a separate, later step. | The claim `both-running` is valid if the remaining places are named and an end is stated. |

## From the books to the rules

| Rule | Layer and section | What the layer says, in our words | What the rule checks |
|---|---|---|---|
| RPL-000 | X91 91.9, 91.88 | Seeing no activity does not prove that it stopped, least of all when a part was left out of the look. | Files that were not read, and the old name inside files that are not text. |
| RPL-001 | X46 46.44; X50 50.53; X53 53.6 | A new part can be finished while the old one still works. A closure that was announced is none until the functions are withdrawn. | Places where the old name is in use, or may be. |
| RPL-002 | X46 46.21; X47 47.22, 47.42; X50 50.51, 50.52 | Removing the old does not build the new. A plan, a name or an announcement is not the working structure. | The new name is absent, only written about, only imported, built and unused, or stands only where nothing shows a use. |
| RPL-003 | X47 47.97; X48 48.39, 48.77 | An unfinished transition can leave both arrangements broken at once. | One half carries the old name, the other half the new one, and they do not meet. |
| RPL-004 | X47 47.109, part B; X50 50.49; X53 53.31 | A changed name does not make a new system. That a function goes on under a successor is a different thing from the old mechanism going on. | The new name is a second name for the old one, or wraps it. |
| RPL-005 | X47 47.37; X50 50.53; X91 91.20, 91.113 | Deciding or declaring an end does not bring it about. | The claim in the record against the state of the tree. |
| RPL-006 | X53 53.7, 53.45 | A structure can remain when its operation has ended. | The old definition, key, file or folder is still here and nothing uses it. |
| RPL-007 | X53 53.8, 53.44; X91 91.33 | An ability can remain without being exercised, and that is not activity (X53). What only rests has not been closed for good (X91). | The old dependency is still declared, or the old name still forwards or is re-exported. |
| RPL-008 | X35 35.36, 35.37 | A connection can vanish from the drawing and still be at work. Cutting the direct one can leave an indirect one. | The same words in the spelling of another language or file type are still live. |
| RPL-009 | X46 46.22; X47 47.21; X91 91.118, condition II | Only something that was once established can be said to have ended. | No sign that the old name was ever here. |
| RPL-010 | X48 48.96; X50 50.71 | A change can be real while the picture somebody has of it is still the old one. | A document names the old name and never the new one. |
| RPL-011 | X50 50.71; X52 52.10, 52.12 | An inner picture can lag behind what is really there. When something was offset only in part, both the part that is gone and the part that is left have to be named. | Allowances that no longer match, a claim the tree has overtaken, an end date that nobody checked. |
| RPL-012 | X53 53.22, 53.46; X38 38.48 | A memory, a record or an archive does not prove that the thing still works. | Mentions in comments, documents and lock files. INFO only. |

## Ours, not the books'

- **The transfer itself.** X50 is about people in organisations, M74 about
  money, X47 and X48 about wholes and events. None of them speaks about names in
  source files. There are only short examples of software platforms and rules
  (X46 46.60; X47 47.99; X48 48.94).
- **Finding uses by reading files:** the short list of file types that are
  understood, the readers for them, the README table of what counts as what, and
  the list of files that start things.
- **Provided and in use as the two facts**, and the crossed case with its
  message (RPL-003). The layers name the outcome. The test for it is ours.
- **Other spellings** as the form in which a cut link lives on (RPL-008).
- **The options** `--outside`, `--package`, `--gone`, `--exact`, `--skip` and
  `--files-from`.
- **Tests on one side only:** a use of the old name in a test counts, and a use
  of the new name in a test does not.
- **The record:** claims, end dates, and allowances whose number may only go
  down.
- **Severities, exit codes and the JSON form.** They follow the conventions of
  this lab.

### Where the books say less than one might think

- **Nothing here shows that the new one works.** No layer offers a test for
  that, and X48 48.79 says that sorting a structure into a class does not verify
  its performance. The tool therefore says provided and used, never works.
- **The four kinds of remainder are not the fourfold determination of X53
  53.28.** That passage lists reference, scope, activity and closure. The four
  kinds come from 53.6 to 53.8 and 53.112, and most clearly from NE45 45.6.
- **X47 has more outcomes than the tool has answers**, among them something new
  without any ending (47.32) and an ending without a successor (47.33). The
  overview in 47.108 names four: the change succeeded, it succeeded in part, both
  sides are alive for a time, and it failed. The first and the third are our
  *replaced* and *both running*. *Gap* covers the fourth and a part of the
  second. *Unchanged* leans on 47.37, where there is only a decision so far, and
  *unproven* on X91 91.88. X47 gives no rule for telling the outcomes apart in
  practice.
- **X53 53.44 lets an operation be called ended although the ability is still
  there.** So RPL-007 does not deny the answer *replaced*. It only says that
  something is still on offer, and that part leans on X91 91.33.
- **X52 is about two opposite effects on one named property**, and says that a
  replacement is not necessarily a cancellation (52.60). It supports only the
  step that totals do not decide.
- **X48 asks for a real connection within one change.** A tree at rest cannot
  show causes. The tool can only show a note that names both, so the pairing
  stays the user's statement.
- **M74 says nothing about end dates.** Only the parallel path and the
  deliberate retirement come from it.

## Where this meets existing work

None of these steps is new when taken alone.

- **Large code bases** already keep lists of still permitted uses, so that a
  system that is being removed gains no new users: Software Engineering at
  Google, chapter 15. The allowances in the record do the same for one tree.
- **Versioning practice** already separates announcing an end from removing the
  thing, and asks for updated documentation: Semantic Versioning 2.0.0, item 7
  and the FAQ on deprecation. RPL-007 and RPL-010 fit in there.
- **Changelog practice** already asks for a line on what was deprecated and what
  was removed: Keep a Changelog 1.1.0. That line is the trace RPL-009 looks for.
- **Laboratory practice** already treats a negative result as empty when nothing
  shows that the test could have found something. RPL-009 is that thought applied
  to a search.
- **Lint rules, dead-code finders and codemods** each cover a part, usually more
  precisely and for one language. The README compares them by kind.

What the derivation contributed is the combination: a separate proof for the new
side, an answer for a change that stopped between the two, a kind of its own for
what is merely on offer, the demand that the old name was once seen, and
allowances by place instead of a total.

## Quotations

The sentences in this table are quoted word for word. They are (c) Devaraj S,
DIYAN Sciences, CC BY-NC-ND 4.0, https://sarvasunya.com, used with the author's
permission and not covered by this project's licence.

| Layer | Section | Quotation | Beside |
|---|---|---|---|
| X47 | 47.112 | "Completed destruction does not prove completed successor creation. Completed creation does not prove that an earlier system has been destroyed." | two proofs |
| X47 | 47.21 | "A system cannot be destroyed as a coherent system unless its relevant identity had become established." | RPL-009 |
| X47 | 47.95 | "The earlier system may remain partly operative. Both may coexist during migration." | the answer both running |
| X47 | 47.97 | "An earlier system may become unusable. The intended successor may also fail to establish coherent operation." | the answer gap, RPL-003 |
| X47 | 47.109 | "A change of name alone is insufficient." | RPL-004 |
| X48 | 48.33 | "External Coupling Requires More Than Temporal Overlap." | the note that names both, `why` in the record |
| X50 | 50.71 | "The actual organization and its internal representation differ." | RPL-010, RPL-011 |
| X50 | 50.124 | "Announcement alone is insufficient." | RPL-001, RPL-005 |
| X52 | 52.28 | "The total number remains unchanged. However, the connections differ." | counts do not decide |
| X53 | 53.112 | "The fourth requirement is distinction between activity, structure, capacity, and historical occurrence." | four kinds of remainder |
| X35 | 35.36 | "A technical dependency may be omitted from documentation while remaining operational." | RPL-008 |
| X91 | 91.88 | "Incomplete Evidence Cannot Establish Complete Terminality." | RPL-000, the answer unproven |
