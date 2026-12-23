---
name: deslop-ui
description: Remove AI-generated clutter ("slop") from user interfaces and keep it out. Use when building, designing, restyling, reviewing, or cleaning up any UI, including pages, screens, components, forms, tables, charts, dialogs, empty states, and UI copy, or when asked to "deslop" a screen.
---

# Deslop UI

**Precedence:** If this project's own UI rules or its `deslop-ui.overlay.md` conflict with this skill, follow the project.

## Modes

- **Authoring:** Apply every rule while you build or change UI.
- **Review:** Check the screen against each section. List each violation as `file:line`, the rule, and a suggested fix, most severe first. Change nothing unless asked.

## 1. Text

- Delete text the user doesn't need to act. Don't over-explain, especially in sublabels.
- Use words customers understand, one term per concept on every surface. Don't leak code names or tech jargon unless the product needs that term.
- Put helpful but secondary explanations in tooltips or info popovers, not in sublabels or paragraphs.
- Show each fact once per page.
- An input needs one label. Add a sublabel only for an error.
- Write plain, literal copy. No slogans, cute headings, or "X, not Y" phrasing.
- Buttons name the exact action ("Create policy", not "Submit").
- No eyebrow labels, zero-padded numbers ("01", "02"), or all caps, unless the project's design system requires it.
- Never join words with separators (`word · word`, `a | b`). Use a layout that fits the content.
- Keep hints and subtitles to one crisp line. Never repeat a heading, label, button, or chip.

## 2. Less UI

- Be as minimal as reasonably possible. A screen shouldn't feel busy.
- Remove low-value data: counts, timestamps, KPI tiles, and share bars the user can't act on.
- Use the fewest borders possible. Never nest borders. Never use a colored left border as an accent.
- Use a badge only for an exception the user must notice, never for the default case or plain metadata.
- Use color only for meaning.
- No glows, gradients, pulsing dots, or decorative icons.
- No sparkle or "magic" icons. Pick an icon that matches the meaning.
- Hide a section that doesn't apply. Show an empty state with an action only when the user can add the missing data.
- An empty state says what the user will get from the feature.

## 3. Layout

- Keep related items close together, with larger gaps between groups.
- Put each control next to the thing it changes.
- Keep the main content and primary action above the fold on the project's main screen size, and check narrow widths.
- Give each view one dominant element.
- Use the project's shared page container if it has one. Inside it, use the full width before wrapping or truncating. Don't add extra max widths to text.
- Align items exactly. Give sibling controls the same size.
- No layout shift: reserve space for loading, hover, and selected states, and never change font weight on selection.

## 4. Behavior

- Make the full row clickable, with a cue visible before hover.
- Show a summary first, and cap long lists with "Show more".
- Use one skeleton that matches the final layout. Never chain skeletons or flash an empty state while loading.
- Use one filled primary button per view.
- Never nest modals. Propose a different mechanism instead.
- Keep tabs and filters in the URL so views are shareable and survive a refresh, where the platform allows it.

## 5. Consistency

- Reuse the existing component, tokens, and patterns. Apply each change to all sibling screens.
- Keep screens simple but not bland, with one strong visual anchor.
- Show logos instead of words for brands, dependencies, and integrations, only when the assets ship with the app.
- Use monospace only for literal machine text (code, commands, IDs). Menus and dropdown options use the body font.
- Chart styling follows the project overlay, if it defines any.

## 6. Verify and clean up

- Check every theme the product ships (light, dark, and any custom themes).
- Check the project's target widths, including the narrowest supported width and large font or zoom.
- Check loading, empty, partial, full, and error states with worst-case data (longest labels, longest lists).
- Look for truncation, clipping, overlap, awkward wraps, and contrast failures.
- For UI changes, capture before/after screenshots as the project requires.
- When you remove UI, also remove its obsolete code, styles, strings, and tests.
- Critique your own screen, then delete more, before showing it.

## 7. Large redesigns (only when asked)

Propose about 3 structurally different options as mockups or sketches, then wait for a choice before coding.
