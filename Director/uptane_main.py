# Director/uptane_main.py
# R5: the stateless baseline uses the same Director as MUCA (manuscript VI-A: the baseline
# shares the repository and transport configuration). Kept for backward compatibility.
from main import main

if __name__ == "__main__":
    main()
