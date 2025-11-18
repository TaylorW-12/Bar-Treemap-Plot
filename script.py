import dash
from dash import dcc, html, Input, Output
import plotly.graph_objects as go
import pandas as pd
import numpy as np

# =========================
# RAW DATA
# =========================
data = {
    'Group': [
        'Initial Access', 'Initial Access', 'Initial Access', 'Initial Access', 'Initial Access',
        'Initial Access', 'Initial Access', 'Initial Access', 'Initial Access', 'Initial Access',
        'Initial Access', 'Initial Access', 'Initial Access',
        'Initial Access', 'Initial Access'
    ],
    'TTP': [
        'T1566','T1566','T1566','T1566','T1566',
        'T1566','T1566','T1566','T1566','T1566',
        'T1190','T1190','T1190',
        'T1133','T1133'
    ],
    'Technique': [
        'Phishing','Phishing','Phishing','Phishing','Phishing',
        'Phishing','Phishing','Phishing','Phishing','Phishing',
        'Exploit Public-Facing Application','Exploit Public-Facing Application','Exploit Public-Facing Application',
        'External Remote Services','External Remote Services'
    ],
    'Sub_TTP': [
        'Spearphishing Attachment','Spearphishing Attachment','Spearphishing Attachment',
        'Spearphishing Link','Spearphishing Link','Spearphishing Link','Spearphishing Link',
        'Spearphishing via Service','Spearphishing via Service','Spearphishing via Service',
        'None','None','None',
        'None','None'
    ],
    'Score': [1,1,1,1,1,0,0,0,1,0,1,1,0,1,1]
}

df = pd.DataFrame(data)

# =========================
# BAR CHART DATA
# =========================
group_counts = df['Group'].value_counts()

# =========================
# DASH APP
# =========================
app = dash.Dash(__name__)

app.layout = html.Div(
    style={"display": "flex", "flexDirection": "row"},
    children=[
        html.Div(
            id="tree-container",
            style={"width": "50%", "padding": "20px"},
            children=[
                html.H3("Dendrogram (Click a bar on the right)")
            ]
        ),
        html.Div(
            style={"width": "50%", "padding": "20px"},
            children=[
                dcc.Graph(
                    id="bar-chart",
                    figure=go.Figure(
                        data=[
                            go.Bar(
                                x=group_counts.index,
                                y=group_counts.values,
                                marker=dict(color=["#1f77b4", "#ff7f0e", "#2ca02c"])
                            )
                        ],
                        layout=go.Layout(
                            title="Counts per Group",
                            clickmode="event+select"
                        )
                    )
                )
            ]
        )
    ]
)

# =========================
# CALLBACK: UPDATE DENDROGRAM
# =========================
@app.callback(
    Output("tree-container", "children"),
    Input("bar-chart", "clickData")
)
def update_tree(clickData):
    if clickData is None:
        return [html.H3("Dendrogram (Click a bar)")]

    group_clicked = clickData['points'][0]['x']
    subset = df[df['Group'] == group_clicked]
    total = len(subset)

    # Build hierarchy: Technique → Sub_TTP → %
    hierarchy = {}
    for tech in subset['Technique'].unique():
        tech_subset = subset[subset['Technique'] == tech]
        hierarchy[tech] = {}

        for sub in tech_subset['Sub_TTP'].unique():
            sub_count = len(tech_subset[tech_subset['Sub_TTP'] == sub])
            pct = round((sub_count / total) * 100, 1)
            hierarchy[tech][sub] = f"{pct}%"

    # Build a text version of the dendrogram
    tree_lines = [
        html.H3(f"Dendrogram for: {group_clicked}"),
        html.Pre(build_tree_text(group_clicked, hierarchy))
    ]

    return tree_lines


def build_tree_text(root, hierarchy):
    """Return a pretty ASCII tree like a dendrogram."""
    lines = [f"{root}"]

    for tech, subs in hierarchy.items():
        lines.append(f" └── {tech}")
        for sub, pct in subs.items():
            lines.append(f"      └── {sub} ({pct})")

    return "\n".join(lines)


# =========================
# RUN APP
# =========================
if __name__ == "__main__":
    app.run(debug=True)
