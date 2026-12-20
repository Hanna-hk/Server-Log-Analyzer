"""
gui_app.py - Graphical User Interface for the Server Log Analyzer.

Provides a Tkinter-based two-screen application:
  - Main screen: file selection, data processing, stats deletion.
  - Dashboard screen: navigation to interactive matplotlib charts.

Processing runs in a background thread to keep the UI responsive.
Parsed log entries and computed statistics are cached on disk (pickle / JSON)
so subsequent runs skip the expensive parsing step.
"""
import tkinter as tk
from tkinter import filedialog, messagebox
from src.loader import Loader
from src.stats import Statistics
from src.visualizer import StatsVisualizer
from src.log import logger
import os
import pickle
import threading
import json
import glob
import hashlib


class LogAnalyzerGUI:
    def __init__(self, root):
        """
        Initialize the application, build both screens, and display the main screen.
        """
        self.root = root
        self.root.configure(bg="#FFEBEF")
        self.filename_of_stats = 'src/stats/statistics.json'
        self.root.title("Server Logs Analysis")
        self.root.geometry("500x500")
        self.selected_file_path = tk.StringVar()
        self.selected_host_path = tk.StringVar()

        self.is_processing = False
        self.processing_error = None
        self.processing_success = False
        self.last_calculated_stats = None

        self.main_frame = tk.Frame(root, bg="#FFEBEF")
        self.dashboard_frame = tk.Frame(root, bg="#FFEBEF")

        self._create_main_screen()
        self._create_dashboard_screen()

        self.show_screen(self.main_frame)

    def show_screen(self, frame_to_show):
        """
        Switch the visible screen by hiding all frames and packing the requested one.
        """
        self.main_frame.pack_forget()
        self.dashboard_frame.pack_forget()
        frame_to_show.pack(fill="both", expand=True, pady=20)

    def _create_main_screen(self):
        """
        Build the main screen widgets.
        """
        self.label = tk.Label(self.main_frame, text="Choose file with logs (.log)", bg="#FFEBEF", fg="#6D1A2B",
                              font=("Arial", 11, "bold"))
        self.label.pack(pady=5)

        self.entry = tk.Entry(self.main_frame, textvariable=self.selected_file_path, width=50, bg="#FFFFFF",
                              fg="#6D1A2B", insertbackground="#6D1A2B", selectbackground="#FFC0CB", relief="flat", bd=2)
        self.entry.pack(pady=5)

        self.btn_browse = tk.Button(self.main_frame, text="Select file...", command=self.browse_file, bg="#FF99B4",
                                    fg="white", activebackground="#FFB6C1", activeforeground="white", relief="flat",
                                    font=("Arial", 9, "bold"))
        self.btn_browse.pack(pady=5)

        self.label_host = tk.Label(self.main_frame, text="Choose host file (.csv)", bg="#FFEBEF", fg="#6D1A2B",
                                   font=("Arial", 11, "bold"))
        self.label_host.pack(pady=5)

        self.entry_host = tk.Entry(self.main_frame, textvariable=self.selected_host_path, width=50, bg="#FFFFFF",
                                   fg="#6D1A2B", insertbackground="#6D1A2B", selectbackground="#FFC0CB", relief="flat",
                                   bd=2)
        self.entry_host.pack(pady=5)

        self.btn_browse_host = tk.Button(self.main_frame, text="Select file...",
                                         command=lambda: self.browse_file("csv"), bg="#FF99B4", fg="white",
                                         activebackground="#FFB6C1", activeforeground="white", relief="flat",
                                         font=("Arial", 9, "bold"))
        self.btn_browse_host.pack(pady=5)

        self.cat_frames = [
            "   🐾 🐾 🐱",
            "   🐾 🐱 🐾",
            "   🐱 🐾 🐾",
            " 🐾 🐾 🐱  ",
        ]
        self.current_frame = 0
        self.label_animation = tk.Label(self.main_frame, text="", font=("Courier", 14, "bold"), fg="#FF4D7D",
                                        bg="#FFEBEF")
        self.label_animation.pack(pady=10)

        self.btn_process = tk.Button(self.main_frame, text="Transform Data", bg="#FF668F", fg="white",
                                     font=("Arial", 11, "bold"), activebackground="#FF99B4", activeforeground="white",
                                     relief="flat", command=self.start_processing_thread)
        self.btn_process.pack(pady=10)

        self.btn_delete = tk.Button(self.main_frame, text="Delete Stats", bg="#FF668F", fg="white",
                                     font=("Arial", 11, "bold"), activebackground="#FF99B4", activeforeground="white",
                                     relief="flat", command=self.delete_stats)
        self.btn_delete.pack(pady=10)

        if self.__check_if_stats_exist():
            self.btn_go_to_dash = tk.Button(self.main_frame, text="View Dashboard", bg="#FFB6C1", fg="#6D1A2B",
                                            activebackground="#FFEBEF", activeforeground="#6D1A2B", relief="flat",
                                            font=("Arial", 10, "bold"),
                                            command=lambda: self.show_screen(self.dashboard_frame))
            self.btn_go_to_dash.pack(pady=5)

    def _create_dashboard_screen(self):
        """
        Build the dashboard screen widgets.
        """
        self.dash_label = tk.Label(self.dashboard_frame, text="Analysis Dashboard", font=("Arial", 16, "bold"),
                                   fg="#6D1A2B", bg="#FFEBEF")
        self.dash_label.pack(pady=20)

        self.dash_info = tk.Label(self.dashboard_frame,
                                  text="Data has been successfully processed! \nYou can now inspect the charts.",
                                  font=("Arial", 10, "bold"), fg="#8A3545", bg="#FFEBEF")
        self.dash_info.pack(pady=10)

        self.btn_charts = tk.Button(self.dashboard_frame, text="Show Interactive Charts", bg="#FF668F", fg="white",
                                    font=("Arial", 11, "bold"), width=25, activebackground="#FF99B4",
                                    activeforeground="white", relief="flat", command=self.show_charts)
        self.btn_charts.pack(pady=15)

        self.btn_back = tk.Button(self.dashboard_frame, text="Back to Main Screen", bg="#FFB6C1", fg="#6D1A2B",
                                  font=("Arial", 10, "bold"), width=25, activebackground="#FFEBEF",
                                  activeforeground="#6D1A2B", relief="flat",
                                  command=lambda: self.show_screen(self.main_frame))
        self.btn_back.pack(pady=10)

    def browse_file(self, type="log"):
        """
        Open a file-chooser dialog and store the selected path in the appropriate StringVar.
        """
        file_path = filedialog.askopenfilename(
            filetypes=[("Log file", f"*.{type}"), ("All files", "*.*")]
        )
        if file_path and type.lower() == "log":
            self.selected_file_path.set(file_path)
            logger.info("Log file has been uploaded")
        elif file_path and type.lower() == "csv":
            self.selected_host_path.set(file_path)
            logger.info("Csv file has been uploaded")

    def animate_cat(self):
        """
        Drive the cat animation loop while data is being processed.
        Cycles through cat_frames every 200 ms using root.after() when
        is_processing is True. When processing finishes, clears the animation
        label, re-enables the process button.
        """
        if self.is_processing:
            frame = self.cat_frames[self.current_frame]
            self.label_animation.config(text=f"Processing... {frame}")
            self.current_frame = (self.current_frame + 1) % len(self.cat_frames)
            self.root.after(200, self.animate_cat)
        else:
            self.label_animation.config(text="")
            self.btn_process.config(state="normal")
            if self.processing_error:
                if "FileNotFoundError" in self.processing_error or "No such file" in self.processing_error:
                    messagebox.showerror(
                        "File Missing",
                        "The selected file could not be found.\n\nPlease check if the file path is correct and try again."
                    )
                elif "Incorrect file type" in self.processing_error:
                    messagebox.showerror(
                        "Invalid Format",
                        f"Validation Failed:\n{self.processing_error}"
                    )
                else:
                    messagebox.showerror(
                        "Processing Failure",
                        f"An unexpected system error occurred during log analysis:\n\n{self.processing_error}"
                    )
            elif self.processing_success:
                self.btn_charts.config(state="normal")
                messagebox.showinfo("Success", "Data has been transformed and JSON report generated!")
                self.show_screen(self.dashboard_frame)

    def start_processing_thread(self):
        """
        Validate inputs and launch process_data in a daemon background thread.
        """
        if self.is_processing:
            return
        path = self.selected_file_path.get()
        path_host = self.selected_host_path.get()
        if not path or not path_host:
            messagebox.showwarning("Missing file", "You must select a file")
            return
        self.is_processing = True
        self.processing_error = None
        self.processing_success = False
        self.btn_charts.config(state="disabled")
        self.animate_cat()
        self.btn_process.config(state="disabled")
        threading.Thread(target=self.process_data, args=(path, path_host), daemon=True).start()
    def delete_stats(self):
        """
        Delete the cached statistics JSON file after user confirmation.
        """
        if self.is_processing:
            return
        stats_files = glob.glob("src/stats/*.json")
        if not stats_files:
            messagebox.showwarning("Not found", "No stats file to delete.")
            return
        confirm = messagebox.askyesno("Confirm", "Are you sure you want to delete the stats?")
        if confirm:
            for f in stats_files:
                os.remove(f)
            self.last_calculated_stats = None
            messagebox.showinfo("Deleted", "Stats have been deleted.")
            logger.info("Stats file has been deleted")
    def process_data(self, path, path_host):
        """
        Parse log files, compute statistics, and cache results to disk.
        """
        try:
            key = hashlib.sha1(
                f"{os.path.abspath(path)}|{os.path.getsize(path)}|{os.path.getmtime(path)}".encode()
            ).hexdigest()[:12]
            transformed_data_file = f"data/transformed/{key}.pkl"
            self.filename_of_stats = f"src/stats/{key}.json"
            if os.path.exists(transformed_data_file) and os.path.getsize(transformed_data_file) > 0:
                logger.info("Loading data from cache...")
                entries = self.load_pickle_generator(transformed_data_file)
                logger.info("Data has been loaded from cache")
            else:
                logger.info("Parsing log files...")
                loaded_logs = Loader(path, path_host)
                os.makedirs(os.path.dirname(transformed_data_file), exist_ok=True)
                with open(transformed_data_file, "wb") as f:
                    for entry in loaded_logs.read_file():
                        pickle.dump(entry, f)
                logger.info("Data has been transformed and safed")
                entries = self.load_pickle_generator(transformed_data_file)
            if self.__check_if_stats_exist():
                logger.info("Loading Stats from cache...")
                with open(self.filename_of_stats, "r", encoding="utf-8") as f:
                    self.last_calculated_stats = json.load(f)
                logger.info("Stats have been loaded from cache")
            else:
                statistics = Statistics(entries, self.filename_of_stats)
                self.last_calculated_stats = statistics.generateRaportJSON(nRequests=1000, thresholdToDetect=100)
            self.processing_success = True
        except Exception as e:
            self.processing_error = str(e)
        finally:
            self.is_processing = False

    def __check_if_stats_exist(self):
        """
        Check whether a non-empty statistics JSON file exists on disk.
        """
        return os.path.exists(self.filename_of_stats) and os.path.getsize(self.filename_of_stats) > 0

    def show_charts(self):
        """
        Load statistics and open the matplotlib visualization window.
        """
        if not self.last_calculated_stats and self.__check_if_stats_exist():
            try:
                with open(self.filename_of_stats, "r", encoding="utf-8") as f:
                    self.last_calculated_stats = json.load(f)
                logger.info("Stats loaded on-demand for visualization")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to read stats file for charts: {e}")
                return
        if self.last_calculated_stats:
            visualizer = StatsVisualizer(self.last_calculated_stats)
            visualizer.plot_summary()
        else:
            messagebox.showwarning("No Data", "No statistics available to display.\nPlease run 'Transform' first.")

    def load_pickle_generator(self, filepath):
        """
        Yield deserialized LogEntry objects from a pickle file.
        """
        with open(filepath, "rb") as f:
            no_error = True
            while no_error:
                try:
                    yield pickle.load(f)
                except EOFError:
                    no_error = False


if __name__ == "__main__":
    root = tk.Tk()
    app = LogAnalyzerGUI(root)
    root.mainloop()
