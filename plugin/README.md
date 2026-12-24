# Namespace Folder

Places every function in a folder of the Functions window named after its C++
namespaces and classes. While the plugin is on for a database:

- The plugin sweeps every function into its folder when the menu or
  `auto_run` switches it on. `auto_run` acts only when a database without a
  stored choice opens.
- The plugin also sweeps a database that opens switched on with unfinished
  analysis.
- A sweep waits until the analysis ends, unless analysis is off.
- A renamed function moves to the folder of its new name.
- A created function lands in its folder, and a deleted one leaves it.
- A function whose start changes stays where IDA files it until the next
  sweep. If it is renamed or deleted before that, it leaves its old folder
  behind.
- The plugin removes a folder when it moves the last function out, or the
  last function in it is deleted. This applies to the folders it derives and
  to the source-file folders of IDA's debug-info loader.

`outer::inner::Widget::Value()` lands in `/outer/inner` at the default depth.
Names are read as IDA shows them, after the rules of its `goodname.cfg`, so
`std::__cxx11::basic_string<char,…>::size()` lands in `/std/string`.
Thunks and compiler clones fold by the function they derive from, lambdas and
local classes by their enclosing function's scope. A function whose name has
no namespace is moved only out of a folder its old name derived, back to the
root.

The menu **Extensions → Namespace Folder** holds three items:

- **Enabled for this database** turns the plugin on or off. The database
  stores the choice for its next open.
- **Sweep** places every function again.
- **Settings for this database** opens the settings editor for the database.

A function renamed while the plugin is off stays in its old folder unless
`respect_user_folders` is off.

## Settings

| Key | Default | Meaning |
| --- | --- | --- |
| `auto_run` | `false` | Enables the plugin in a database that opens without a stored choice. A database switched on or off keeps its choice. |
| `max_depth` | `2` | Deepest folder nesting; deeper scope stays in the name. |
| `respect_user_folders` | `true` | Leaves a function alone while it sits in a folder that neither its name nor its debug info derives. |

```sh
hcli plugin config namespace_folder set max_depth 3
```

A database uses these values of `max_depth` and `respect_user_folders` until
its first sweep. The sweep stores them in the database. After that, only
**Settings for this database** changes them there.
