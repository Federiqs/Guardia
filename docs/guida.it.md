# Guida a guardia

Questa guida è per chi usa il Mac tutti i giorni e non è del mestiere.
[In English](guide.en.md)

![I risultati di un controllo](images/results-it.png)

## Che cosa fa

guardia dà un'occhiata ad alcune cose importanti del tuo Mac:

- se le protezioni di macOS sono attive;
- se tra i programmi che partono da soli ce n'è qualcuno insolito;
- se alcuni file con password o chiavi sono aperti ad altri account.

Per ogni cosa che trova ti spiega che cos'è, perché potrebbe essere normale e che
cosa puoi fare.

## Che cosa non fa

**guardia non è un antivirus.** Non cerca virus, non li elimina e non controlla
il computer mentre lo usi. Se non trova nulla, vuol dire solo che le poche cose
controllate sono a posto. Tieni sempre attive le protezioni del tuo sistema.

## Installarlo

Per ora non c'è un programma pronto da scaricare: bisogna prepararlo dal codice,
con le istruzioni nel [README](../README.md#install). Se non l'hai mai fatto,
chiedi a una persona di fiducia. Alla fine avrai un'app, Guardia, da trascinare
nella cartella Applicazioni.

## Usarlo

1. Apri guardia e premi **Controlla il computer**. Il controllo non modifica
   nulla. Può durare fino a un paio di minuti.
2. Potrebbe comparire una richiesta per aprire Scrivania, Documenti o
   Download. Puoi rispondere di no: guardia salta quelle cartelle e te lo dice.
3. Leggi i risultati con calma. Le etichette sono tre:
   - **Poco urgente**: utile da sapere, spesso va bene anche così;
   - **Da sistemare con calma**: conviene occuparsene;
   - **Da guardare presto**: leggilo oggi. Non vuol dire che il computer sia
     infetto.
4. Se guardia può fare una correzione, vedi il pulsante **Vedi che cosa cambia**.
   Mostra com'è adesso e come sarà dopo. Non succede nulla finché non premi
   **Fai questa modifica**. Con **Non ora** resta tutto com'è.

   ![L'anteprima di una modifica](images/preview-it.png)
5. Per le impostazioni di sistema guardia ti mostra i passi, ma li fai tu.

In alto a destra puoi scegliere italiano o inglese.

## Tornare indietro

Apri **Modifiche fatte**, trova la modifica e premi **Torna indietro**.

Se nel frattempo il file è stato sostituito, se i suoi permessi sono cambiati o se
al suo posto c'è altro, guardia si ferma e non tocca nulla, per non rovinare
qualcosa di nuovo. Le informazioni per tornare indietro sono nella
cartella di guardia: se la cancelli, non potrai più annullare le modifiche.

## Domande frequenti

**Che cosa significa "non determinato"?**
guardia non è riuscito a leggere quell'informazione. Non è una buona né una
cattiva notizia: controlla tu, con i passi indicati.

**Che cosa significa "il controllo è incompleto"?**
Non è stato trovato nulla, ma guardia non ha potuto guardare tutto. Le righe sotto
dicono che cosa manca, per esempio le cartelle che non ha potuto aprire.

**Ha trovato un programma che parte da solo e non lo riconosco. Che faccio?**
Cerca il nome su internet o chiedi a una persona esperta prima di decidere. Puoi
anche disattivarlo con guardia: il programma non viene cancellato e puoi tornare
indietro, a meno che non sia stata creata un'altra voce con lo stesso nome.
L'effetto si vede dal prossimo accesso.

**Dopo una modifica un programma non funziona più.**
Torna indietro da **Modifiche fatte**, poi riavvia il programma. Se avevi
disattivato un avvio automatico, esci e rientra nel tuo account.

**Penso di avere un virus.**
guardia non è lo strumento giusto. Chiedi aiuto a una persona esperta. Non inserire password importanti su quel computer finché
non è stato controllato.

**I miei dati vengono inviati a qualcuno?**
No. guardia non usa internet. Se copi i risultati per chiedere aiuto, rileggili
prima: contengono nomi di file e cartelle.

**Mi chiede la password di amministratore?**
No, mai. Se un programma che si presenta come guardia te la chiede, non
inserirla.
