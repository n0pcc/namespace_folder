# Namespace Folder

Places every function in a folder of the Functions window named after its C++
namespaces and classes, and keeps it there:

- when a database opens with analysis pending, as a new one does, every
  function is swept into its folder once the analysis is done, or at once
  if analysis is off;
- a renamed function moves to the folder of its new name;
- a created function lands in its folder, and a deleted one leaves it;
- a function whose start changes stays where IDA files it until the next
  sweep; renamed or deleted before that, it leaves its old folder behind;
- a folder the plugin derives, or one IDA's debug-info loader made for a
  source file, is removed once the plugin moves its last function out.

`outer::inner::Widget::Value()` lands in `/outer/inner` at the default depth.
Names are read as IDA shows them, after the rules of its `goodname.cfg`, so
`std::__cxx11::basic_string<char,…>::size()` lands in `/std/string`.
Thunks and compiler clones fold by the function they derive from, lambdas and
local classes by their enclosing function's scope. A function whose name has
no namespace is moved only out of a folder its old name derived, back to the
root.

A changed setting applies from the next rename, creation or deletion. Run
**Edit → Plugins → Namespace Folder** to sweep every function again under it.

## Settings

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Places functions at all. |
| `max_depth` | `2` | Deepest folder nesting; deeper scope stays in the name. |
| `respect_user_folders` | `true` | Leaves a function alone while it sits in a folder that neither its name nor its debug info derives. |

```sh
hcli plugin config namespace_folder set max_depth 3
```
