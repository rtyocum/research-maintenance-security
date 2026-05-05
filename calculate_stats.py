import pandas as pd
from scipy.stats import spearmanr
from scipy.stats import pearsonr
import matplotlib.pyplot as plt
import numpy as np

# load data
df = pd.read_csv('all_data.csv')

# Aggregate average latency for Bugs and CVEs per repository
stats = df.groupby(['Repo', 'Type (CVE/Bug)'])['Latency (Days)'].median().unstack()

# source lines of code to generate defect density
sloc_data = {
    'curl': 192824, 
    'openssl': 703745, 
    'nginx': 176983, 
    'redis': 239869, 
    'wireshark': 5022000, 
    'mbedtls': 54777, 
    'sudo': 133479, 
    'httpd': 233967, 
    'mariadb': 1838599
}

# add sloc to the dataframe
stats['SLOC'] = stats.index.map(sloc_data)

# Calculate total CVEs per repository for density calculation
cve_total_counts = df[df['Type (CVE/Bug)'] == 'CVE'].groupby('Repo').size()
stats['Total_CVEs'] = cve_total_counts

# Calculate CVE Density (CVEs per 1000 SLOC)
stats['Density'] = (stats['Total_CVEs'] / stats['SLOC']) * 1000

r_val, p_pearson = pearsonr(stats['Bug'], stats['Density'])
print(f"Pearson correlation between Bug Fix Speed and CVE Density: r={r_val:.2f}, p-value={p_pearson:.4f}")

# 2. Quick Visualization
plt.figure(figsize=(10, 6))
plt.scatter(stats['Bug'], stats['Density'], color='blue', label='Projects')

# Add Labels
for i, txt in enumerate(stats.index):
    plt.annotate(txt, (stats['Bug'].iloc[i], stats['Density'].iloc[i]))

# Regression Line
m, b = np.polyfit(stats['Bug'], stats['Density'], 1)
plt.plot(stats['Bug'], m*stats['Bug'] + b, color='red', linestyle='--', label='Linear Trend')

plt.xlabel('Average Bug Latency (Days)')
plt.ylabel('CVE Density (per 1k LOC)')
plt.title('Maintenance Speed vs. Security Density')
plt.legend()
plt.show()


# Print aggregated statistics for each repository
print("--- AGGREGATED STATISTICS ---")
# Sorting by Bug Latency to see the "Speed Rank" visually
print(stats[['Bug', 'CVE', 'SLOC', 'Total_CVEs', 'Density']].sort_values('Bug'))

# Perform Spearman Rank Correlation Tests

# Correlation between Bug Fix Speed and CVE Fix Speed
rho_speed, p_speed = spearmanr(stats['Bug'], stats['CVE'])

# Correlation between Bug Fix Speed and CVE Density
rho_density, p_density = spearmanr(stats['Bug'], stats['Density'])

print("\n--- SPEARMAN RANK CORRELATION ---")
print(f"Correlation between Bug Fix Speed and CVE Fix Speed: rho={rho_speed:.2f}, p-value={p_speed:.4f}")
print(f"Correlation between Bug Fix Speed and CVE Density: rho={rho_density:.2f}, p-value={p_density:.4f}")
