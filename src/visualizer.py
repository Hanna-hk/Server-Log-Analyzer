"""
visualizer.py visualizes server log statistics using matplotlib,
takes a pre-calculated dictionary of server statistics
and generates a stylized graphical dashboard.
"""
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

class StatsVisualizer:
    def __init__(self, stats_dict):
        self.stats = stats_dict

    def plot_summary(self):
        """
        Generates and displays a  summary dashboard with three subplots.
        1. A pie chart: Shows the distribution of requests by HTTP method.
        2. A line graph: Displays the volume of traffic per hour.
        3. A bar chart: Represents the percentage breakdown of request types (Errors, Bots, and Normal Requests).
        If specific data points are missing from the `stats_dict`, the method
        displays a "No data available" message.
        """
        PIE_COLORS= ['#FF9EBC', '#FFB6C1', '#FFD1DC', '#FF69B4', '#C2A8F0']
        BAR_COLORS = ['#FF4D7D', '#C2A8F0', '#FFB6C1']
        LINE_COLOR = '#FF4D7D'
        BG_COLOR = '#FFF0F5'
        AX_COLOR = '#FFF5F7'
        TITLE_COLOR = '#6D1A2B'
        GRID_COLOR = '#FFD1DC'

        fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(12, 4), layout="constrained")
        fig.patch.set_facecolor(BG_COLOR)
        fig.canvas.manager.set_window_title("Server Logs Visualization Summary")

        for ax in (ax1, ax2, ax3):
            ax.set_facecolor(AX_COLOR)
            ax.title.set_color(TITLE_COLOR)
            for spine in ax.spines.values():
                spine.set_color('#FFB6C1')
            ax.tick_params(colors=TITLE_COLOR)

        methods_data = self.stats.get("Number of Requests per Method", {})
        if methods_data:
            methods = [v for v, k in methods_data.items()]
            data = [k for v, k in methods_data.items()]
            wedges, _ = ax1.pie(data, textprops=dict(color="w"), colors=PIE_COLORS)
            ax1.legend(wedges, methods, title="Methods",
                       loc="center left", bbox_to_anchor=(1, 0, 0.5, 1))
            ax1.set_title("Requests by HTTP Method", fontsize=10)
        else:
            ax1.text(0.5, 0.5, 'No method data available', ha='center', va='center')

        traffic_hours = self.stats.get("Traffic Per Hour", {})
        if traffic_hours:
            hours  = list(traffic_hours.keys())
            number = list(traffic_hours.values())
            ax2.plot(hours, number, marker='o', color=LINE_COLOR,
                     markerfacecolor='#FF9EBC', markeredgecolor=LINE_COLOR)
            ax2.fill_between(hours, number, alpha=0.15, color=LINE_COLOR)
            ax2.xaxis.set_major_locator(MaxNLocator(nbins=8))
            ax2.set_title("Traffic Per Hour")
            ax2.set_xlabel("Hours")
            ax2.set_ylabel("Number of requests")
            ax2.grid(True, color=GRID_COLOR, linestyle='--', alpha=0.7)
        else:
            ax2.text(0.5, 0.5, 'No traffic data available', ha='center', va='center')

        errors = self.stats.get('Total Count Of Errors', None)
        bots = self.stats.get('Total Count Of Bots', None)
        total = self.stats.get('Total Number of Requests', None)
        if errors is not None and bots is not None and total is not None:
            normal = max(0, total - errors - bots)
            x = ["Errors", "Bots", "Normal Requests"]
            y_pct = [
                round(errors / total * 100, 2),
                round(bots   / total * 100, 2),
                round(normal / total * 100, 2),
            ]
            bars = ax3.bar(x, y_pct, color=BAR_COLORS)
            ax3.bar_label(bars, fmt="%.2f%%", padding=3, fontsize=9, color=TITLE_COLOR)
            ax3.set_title("Requests by type (%)")
            ax3.set_xlabel("Type")
            ax3.set_ylabel("Share [%]")
            ax3.set_ylim(0, max(y_pct) * 1.15)
            ax3.grid(True, axis='y', color=GRID_COLOR, linestyle='--', alpha=0.7)
        else:
            ax3.text(0.5, 0.5, 'No data available', ha='center', va='center')

        plt.show()