# Γραμματοσειρές για PDF

Τα αρχεία `DejaVuSans.ttf` και `DejaVuSans-Bold.ttf` δεν περιλαμβάνονται στο
Git repository (binary αρχεία). Η εφαρμογή τα αναζητά με αυτή τη σειρά:

1. Στον φάκελο που ορίζει η μεταβλητή περιβάλλοντος `FONT_DIR`
2. Σε αυτόν τον φάκελο (`assets/fonts/`)
3. Στο σύστημα: `/usr/share/fonts/truetype/dejavu/` ή `/usr/share/fonts/dejavu/`

Με Docker δεν χρειάζεται να κάνετε τίποτα — η εικόνα εγκαθιστά το πακέτο
`fonts-dejavu-core`. Χωρίς Docker, εγκαταστήστε το ίδιο πακέτο
(`sudo apt install fonts-dejavu-core`) ή κατεβάστε τις γραμματοσειρές από
https://dejavu-fonts.github.io/ και τοποθετήστε τα δύο `.ttf` εδώ.
