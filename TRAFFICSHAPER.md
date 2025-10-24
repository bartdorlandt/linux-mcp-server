# Trafficshaper

This is the help of the trafficshaper tool:

```
   trafficshaper cli version =>  Shows trafficshaper CLI current version.
   trafficshaper del pe1 all =>  Deletes all trafficshaper rules applied to pe1 interfaces
   trafficshaper del pe1 ge002 =>  Deletes all trafficshaper rules applied to pe1 ge-0/0/2 interface
   trafficshaper del pe1 ge003 =>  Deletes all trafficshaper rules applied to pe1 ge-0/0/3 interface
   trafficshaper del pe2 all =>  Deletes all trafficshaper rules applied to pe2 interfaces
   trafficshaper del pe2 ge002 =>  Deletes all trafficshaper rules applied to pe2 ge-0/0/2 interface
   trafficshaper del pe2 ge003 =>  Deletes all trafficshaper rules applied to pe2 ge-0/0/3 interface
   trafficshaper help =>  Shows help to understand which command use to shape traffic in LSPs containing \"pe1 => pe2\" and \"pe2 => pe1\" hops
   trafficshaper license =>  Displays the trafficshaper CLI License.
   trafficshaper reset =>  Resets all trafficshaper rules applied to every interfaces from traffic impairment generator.
   trafficshaper set pe1 ge002 =>  Sets trafficshaper delay rule to pe1 ge-0/0/2 interface by --delay <DELAY> in ms.
   trafficshaper set pe1 ge003 =>  Sets trafficshaper delay rule to pe1 ge-0/0/3 interface by --delay <DELAY> in ms.
   trafficshaper set pe2 ge002 =>  Sets trafficshaper delay rule to pe2 ge-0/0/2 interface by --delay <DELAY> in ms.
   trafficshaper set pe2 ge003 =>  Sets trafficshaper delay rule to pe2 ge-0/0/3 interface by --delay <DELAY> in ms.
   trafficshaper show all =>  Shows trafficshaper rules applied to all interfaces from traffic impairment generator.
   trafficshaper show pe1 ge002 =>  Shows trafficshaper rules applied to pe1 ge-0/0/2 interface.
   trafficshaper show pe1 ge003 =>  Shows trafficshaper rules applied to pe1 ge-0/0/3 interface.
   trafficshaper show pe2 ge002 =>  Shows trafficshaper rules applied to pe2 ge-0/0/2 interface.
   trafficshaper show pe2 ge003 =>  Shows trafficshaper rules applied to pe2 ge-0/0/3 interface.
```