import tkinter as tk
from tkinter import filedialog

root = tk.Tk()
root.withdraw()

file = filedialog.askopenfile(title='select file', initialdir='.', filetypes=(('all file', '*'), ('모든 파일', '*.*')))

if not file:
    exit(0)

path = file.name
with open(path, 'rb') as f:
    data = f.read()

signature = data[:4]
if signature == b'\x7FELF':
    print("ELF file")
    