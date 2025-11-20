import pandas as pd
import json

def generate_interactive_html(df, malware_data=None):
    """
    Generate interactive HTML with stacked bar charts for malware TTP analysis.
    
    Parameters:
    - df: DataFrame with columns ['Group', 'TTP', 'Technique', 'Sub_TTP', 'Score']
    - malware_data: Optional dict with malware names as keys and group scores as values
                   Format: {'Malware1': {'Command and Control': 5, 'Initial Access': 3, ...}}
    """
    
    # Process TTP hierarchy data
    ttp_hierarchy = {}
    for _, row in df.iterrows():
        group = row['Group']
        ttp = row['TTP']
        technique = row['Technique']
        sub_ttp = row['Sub_TTP']
        score = row['Score']
        
        if group not in ttp_hierarchy:
            ttp_hierarchy[group] = {}
        if ttp not in ttp_hierarchy[group]:
            ttp_hierarchy[group][ttp] = {
                'technique': technique,
                'sub_ttps': {},
                'total_score': 0
            }
        
        if sub_ttp != 'None':
            if sub_ttp not in ttp_hierarchy[group][ttp]['sub_ttps']:
                ttp_hierarchy[group][ttp]['sub_ttps'][sub_ttp] = 0
            ttp_hierarchy[group][ttp]['sub_ttps'][sub_ttp] += score
        
        ttp_hierarchy[group][ttp]['total_score'] += score
    
    # Generate malware data if not provided
    if malware_data is None:
        malware_data = generate_sample_malware_data(df)
    
    html_content = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Malware TTP Analysis</title>
        <style>
            * {{
                margin: 0;
                padding: 0;
                box-sizing: border-box;
            }}
            
            body {{
                font-family: Arial, sans-serif;
                padding: 20px;
                background-color: #f5f5f5;
            }}
            
            .container {{
                max-width: 1400px;
                margin: 0 auto;
                display: flex;
                gap: 30px;
            }}
            
            .chart-section {{
                flex: 2;
                background: white;
                padding: 30px;
                border-radius: 8px;
                box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            }}
            
            .legend-section {{
                flex: 1;
                display: flex;
                flex-direction: column;
                gap: 20px;
            }}
            
            .legend-box {{
                background: white;
                padding: 25px;
                border-radius: 8px;
                box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            }}
            
            .legend-title {{
                font-size: 24px;
                font-weight: bold;
                margin-bottom: 15px;
            }}
            
            .legend-item {{
                display: flex;
                align-items: center;
                margin-bottom: 12px;
                font-size: 16px;
            }}
            
            .legend-color {{
                width: 30px;
                height: 30px;
                border-radius: 50%;
                margin-left: 10px;
            }}
            
            .chart-wrapper {{
                width: 100%;
                padding: 20px 0;
            }}
            
            .chart-container {{
                display: flex;
                gap: 60px;
                align-items: flex-end;
                justify-content: center;
                height: 450px;
                margin-bottom: 20px;
            }}
            
            .bar-column {{
                display: flex;
                flex-direction: column;
                align-items: center;
                gap: 10px;
            }}
            
            .bar-container {{
                width: 120px;
                height: 400px;
                position: relative;
                display: flex;
                flex-direction: column;
                justify-content: flex-end;
            }}
            
            .bar {{
                width: 100%;
                border: 3px solid #333;
                cursor: pointer;
                transition: transform 0.2s;
                overflow: hidden;
            }}
            
            .bar:hover {{
                transform: scale(1.05);
            }}
            
            .bar-segment {{
                width: 100%;
                transition: opacity 0.2s;
            }}
            
            .bar-label {{
                font-weight: bold;
                font-size: 16px;
                text-align: center;
            }}
            
            .hierarchy-box {{
                background: white;
                padding: 25px;
                border-radius: 8px;
                box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            }}
            
            .hierarchy-title {{
                font-size: 20px;
                font-weight: bold;
                margin-bottom: 20px;
                text-align: center;
            }}
            
            .tree {{
                display: flex;
                flex-direction: column;
                align-items: center;
            }}
            
            .node {{
                background: #5dade2;
                color: white;
                padding: 15px 25px;
                border-radius: 25px;
                margin: 10px;
                font-weight: bold;
                text-align: center;
            }}
            
            .node-children {{
                display: flex;
                gap: 15px;
                justify-content: center;
                flex-wrap: wrap;
            }}
            
            .connector {{
                width: 2px;
                height: 30px;
                background: #333;
                margin: 0 auto;
            }}
            
            .tooltip {{
                position: fixed;
                background: rgba(0, 0, 0, 0.9);
                color: white;
                padding: 12px;
                border-radius: 5px;
                font-size: 14px;
                pointer-events: none;
                display: none;
                z-index: 1000;
                max-width: 300px;
            }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="chart-section">
                <h1 style="margin-bottom: 30px;">Malware TTP Distribution</h1>
                <div class="chart-wrapper">
                    <div class="chart-container" id="chartContainer"></div>
                </div>
            </div>
            
            <div class="legend-section">
                <div class="legend-box">
                    <div class="legend-title">Legend:</div>
                    <div class="legend-item">
                        <strong>Command and Control</strong>
                        <div class="legend-color" style="background: #5dade2;"></div>
                    </div>
                    <div class="legend-item">
                        <strong>Initial Access</strong>
                        <div class="legend-color" style="background: #f4d03f;"></div>
                    </div>
                    <div class="legend-item">
                        <strong>Research & Development</strong>
                        <div class="legend-color" style="background: #ec5f9f;"></div>
                    </div>
                </div>
                
                <div class="hierarchy-box">
                    <div class="hierarchy-title">TTP Hierarchy</div>
                    <div class="tree" id="hierarchyTree"></div>
                </div>
            </div>
        </div>
        
        <div class="tooltip" id="tooltip"></div>
        
        <script>
            const malwareData = {json.dumps(malware_data)};
            const ttpHierarchy = {json.dumps(ttp_hierarchy)};
            
            const groupColors = {{
                'Command and Control': '#5dade2',
                'Initial Access': '#f4d03f',
                'Research & Development': '#ec5f9f'
            }};
            
            function renderCharts() {{
                const container = document.getElementById('chartContainer');
                container.innerHTML = '';
                
                console.log('Malware Data:', malwareData);
                
                Object.keys(malwareData).forEach((malwareName) => {{
                    const data = malwareData[malwareName];
                    const total = Object.values(data).reduce((sum, val) => sum + val, 0);
                    
                    console.log(`${{malwareName}}: Total = ${{total}}`, data);
                    
                    if (total === 0) return;
                    
                    // Create column wrapper
                    const barColumn = document.createElement('div');
                    barColumn.className = 'bar-column';
                    
                    // Create bar container
                    const barContainer = document.createElement('div');
                    barContainer.className = 'bar-container';
                    
                    // Create the bar
                    const bar = document.createElement('div');
                    bar.className = 'bar';
                    
                    // Calculate total height for the bar based on max value
                    let barHeight = 0;
                    const segmentOrder = ['Command and Control', 'Initial Access', 'Research & Development'];
                    
                    segmentOrder.forEach(group => {{
                        if (data[group] && data[group] > 0) {{
                            const percentage = (data[group] / total) * 100;
                            const pixelHeight = (data[group] / total) * 350; // Use pixel height
                            
                            const segment = document.createElement('div');
                            segment.className = 'bar-segment';
                            segment.style.height = pixelHeight + 'px';
                            segment.style.backgroundColor = groupColors[group];
                            segment.dataset.group = group;
                            segment.dataset.value = data[group];
                            segment.dataset.malware = malwareName;
                            
                            segment.addEventListener('mouseenter', (e) => {{
                                showTooltip(e, malwareName, group, data[group], percentage);
                            }});
                            
                            segment.addEventListener('mousemove', (e) => {{
                                const tooltip = document.getElementById('tooltip');
                                tooltip.style.left = (e.pageX + 10) + 'px';
                                tooltip.style.top = (e.pageY + 10) + 'px';
                            }});
                            
                            segment.addEventListener('mouseleave', hideTooltip);
                            
                            segment.addEventListener('click', () => {{
                                showHierarchy(group);
                            }});
                            
                            bar.appendChild(segment);
                            barHeight += pixelHeight;
                        }}
                    }});
                    
                    bar.style.height = barHeight + 'px';
                    barContainer.appendChild(bar);
                    
                    // Create label
                    const label = document.createElement('div');
                    label.className = 'bar-label';
                    label.textContent = malwareName;
                    
                    barColumn.appendChild(barContainer);
                    barColumn.appendChild(label);
                    container.appendChild(barColumn);
                }});
            }}
            
            function showTooltip(e, malware, group, value, percentage) {{
                const tooltip = document.getElementById('tooltip');
                tooltip.innerHTML = `
                    <strong>${{malware}}</strong><br>
                    ${{group}}: ${{value}}<br>
                    ${{percentage.toFixed(1)}}% of total<br>
                    <em>Click to view TTP hierarchy</em>
                `;
                tooltip.style.display = 'block';
                tooltip.style.left = (e.pageX + 10) + 'px';
                tooltip.style.top = (e.pageY + 10) + 'px';
            }}
            
            function hideTooltip() {{
                const tooltip = document.getElementById('tooltip');
                tooltip.style.display = 'none';
            }}
            
            function showHierarchy(group) {{
                const hierarchyTree = document.getElementById('hierarchyTree');
                hierarchyTree.innerHTML = '';
                
                if (!ttpHierarchy[group]) {{
                    hierarchyTree.innerHTML = '<p>No data available for this group</p>';
                    return;
                }}
                
                const rootNode = document.createElement('div');
                rootNode.className = 'node';
                rootNode.textContent = group;
                hierarchyTree.appendChild(rootNode);
                
                const connector1 = document.createElement('div');
                connector1.className = 'connector';
                hierarchyTree.appendChild(connector1);
                
                const ttpContainer = document.createElement('div');
                ttpContainer.className = 'node-children';
                
                Object.keys(ttpHierarchy[group]).forEach(ttp => {{
                    const ttpData = ttpHierarchy[group][ttp];
                    const ttpNode = document.createElement('div');
                    ttpNode.className = 'node';
                    ttpNode.style.fontSize = '14px';
                    ttpNode.textContent = `${{ttp}}`;
                    ttpContainer.appendChild(ttpNode);
                }});
                
                hierarchyTree.appendChild(ttpContainer);
                
                // Show first TTP's sub-TTPs if available
                const firstTTP = Object.keys(ttpHierarchy[group])[0];
                if (firstTTP && Object.keys(ttpHierarchy[group][firstTTP].sub_ttps).length > 0) {{
                    const connector2 = document.createElement('div');
                    connector2.className = 'connector';
                    hierarchyTree.appendChild(connector2);
                    
                    const subTTPContainer = document.createElement('div');
                    subTTPContainer.className = 'node-children';
                    
                    Object.keys(ttpHierarchy[group][firstTTP].sub_ttps).forEach(subTTP => {{
                        const subNode = document.createElement('div');
                        subNode.className = 'node';
                        subNode.style.fontSize = '12px';
                        subNode.style.padding = '10px 15px';
                        subNode.textContent = subTTP;
                        subTTPContainer.appendChild(subNode);
                    }});
                    
                    hierarchyTree.appendChild(subTTPContainer);
                }}
            }}
            
            // Initialize
            renderCharts();
            if (Object.keys(ttpHierarchy).length > 0) {{
                showHierarchy(Object.keys(ttpHierarchy)[0]);
            }}
        </script>
    </body>
    </html>
    """
    
    return html_content

def generate_sample_malware_data(df):
    """Generate sample malware data from the TTP DataFrame"""
    groups = df['Group'].unique()
    
    # Create sample malware with varying distributions
    malware_data = {
        'Malware 1': {},
        'Malware 2': {},
        'Malware 3': {}
    }
    
    for group in groups:
        group_scores = df[df['Group'] == group]['Score'].sum()
        malware_data['Malware 1'][group] = group_scores
        malware_data['Malware 2'][group] = max(1, group_scores - 2)
        malware_data['Malware 3'][group] = max(1, group_scores + 1)
    
    return malware_data

# Example usage
if __name__ == "__main__":
    # Sample data from your example
    data = {
        'Group': [
            'Initial Access', 'Initial Access', 'Initial Access', 'Initial Access', 'Initial Access',
            'Initial Access', 'Initial Access', 'Initial Access', 'Initial Access', 'Initial Access',
            'Initial Access', 'Initial Access', 'Initial Access', 'Initial Access', 'Initial Access'
        ],
        'TTP': [
            'T1566', 'T1566', 'T1566', 'T1566', 'T1566',
            'T1566', 'T1566', 'T1566', 'T1566', 'T1566',
            'T1190', 'T1190', 'T1190',
            'T1133', 'T1133'
        ],
        'Technique': [
            'Phishing', 'Phishing', 'Phishing', 'Phishing', 'Phishing',
            'Phishing', 'Phishing', 'Phishing', 'Phishing', 'Phishing',
            'Exploit Public-Facing Application', 'Exploit Public-Facing Application', 'Exploit Public-Facing Application',
            'External Remote Services', 'External Remote Services'
        ],
        'Sub_TTP': [
            'Spearphishing Attachment', 'Spearphishing Attachment', 'Spearphishing Attachment',
            'Spearphishing Link', 'Spearphishing Link', 'Spearphishing Link', 'Spearphishing Link',
            'Spearphishing via Service', 'Spearphishing via Service', 'Spearphishing via Service',
            'None', 'None', 'None',
            'None', 'None'
        ],
        'Score': [1, 1, 1, 1, 1, 0, 0, 0, 1, 0, 1, 1, 0, 1, 1]
    }
    
    df = pd.DataFrame(data)
    
    # Optional: Provide custom malware data
    custom_malware_data = {
        'Malware 1': {
            'Command and Control': 5,
            'Initial Access': 10,
            'Research & Development': 3
        },
        'Malware 2': {
            'Command and Control': 8,
            'Initial Access': 6,
            'Research & Development': 7
        },
        'Malware 3': {
            'Command and Control': 4,
            'Initial Access': 9,
            'Research & Development': 2
        }
    }
    
    # Generate HTML
    html = generate_interactive_html(df, custom_malware_data)
    
    # Save to file
    with open('malware_ttp_analysis.html', 'w', encoding='utf-8') as f:
        f.write(html)
    
    print("Interactive HTML generated: malware_ttp_analysis.html")
    print("\nTo use with different data:")
    print("1. Load your DataFrame with TTP hierarchy data")
    print("2. Optionally create malware_data dict with group scores")
    print("3. Call: html = generate_interactive_html(df, malware_data)")
    print("4. Save the html to a file and open in browser")
