The dashboard vendors its libraries so the binary does not fetch them and does not need a Node build.

| File | What it is | License |
| --- | --- | --- |
| `cytoscape.min.js` | Cytoscape 3.30.4 | MIT |
| `dagre.min.js` | dagre 0.8.5, Sugiyama layered layout | MIT |
| `cytoscape-dagre.js` | Cytoscape binding for dagre 2.5.0 | MIT |
| `layout-base.js` | Shared layout utilities used by fCoSE | MIT |
| `cose-base.js` | Force-layout core used by fCoSE | MIT |
| `cytoscape-fcose.js` | fCoSE 2.2.0, the web view | MIT |

Script order matters: Cytoscape, then dagre, then cytoscape-dagre, then layout-base, cose-base, and cytoscape-fcose. Each binding registers itself when the `cytoscape` global already exists.
