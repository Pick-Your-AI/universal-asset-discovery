# GitHub project configuration

The delivery tracker is [Project #17](https://github.com/orgs/Pick-Your-AI/projects/17). The [reference project](https://github.com/orgs/Pick-Your-AI/projects/1/views/1) is the source for field option names, colors, descriptions, layout, saved filters, grouping, ordering and visible columns. The captured definitions are in `project/project-fields.yaml` and `project/project-views.yaml`. Provisioning maps by field name to the destination field and option identities.

- Status starts in Backlog. The initial plan leaves GitHub assignees unset. Dependency Status tracks planning prerequisites and Readiness tracks current actionability.
- Preserve reference Tier and Team Workstream names and options. Only use their values where the original semantics apply, such as infrastructure and operations. Put discovery-specific classifications in labels.
- Work Type is Epic, Research, Specification, Dataset or Validation when applicable. Task, feature and subtask labels convey engineering hierarchy. Research Confidence describes evidence on actual research. Contributor fields require verified contributions.
- The reference research filters use the spaced label `type: research`. Maintain that compatibility label along with the canonical `type:research` on scoped research items.
- The organization exposes 11 native types, including Program, Epic, Task, Feature and Subtask. Repository labels preserve phase and hierarchy names independently of native type availability.

GitHub GraphQL exposes workflow names and enabled flags. Action details and roadmap-specific date settings require separate verification when they are absent from supported readback. Keep dates unset until owners accept a delivery schedule.

The reference has six enabled workflows. The destination has five enabled workflows. GitHub disabled **Item added to project** when the default Status values changed to the exact reference options. Provisioning explicitly writes Backlog on new items and reads it back. Review the saved action and enable a compatible add-to-Backlog rule in Project settings if that UI is available.
